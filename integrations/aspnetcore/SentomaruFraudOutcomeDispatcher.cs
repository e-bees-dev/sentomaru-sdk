using System.Text.Json.Serialization;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>4.30.0 (#587): one fraud outcome label sent to <c>POST fraud/outcomes</c>.</summary>
public sealed record FraudOutcomeLabelDto
{
    [JsonPropertyName("evaluationId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? EvaluationId { get; init; }

    [JsonPropertyName("transactionId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TransactionId { get; init; }

    [JsonPropertyName("outcome")]
    public required string Outcome { get; init; }

    [JsonPropertyName("labeledAt")]
    public required DateTimeOffset LabeledAt { get; init; }
}

/// <summary>4.30.0 (#587): batch body for <c>POST fraud/outcomes</c>.</summary>
public sealed record FraudOutcomeBatchRequestDto
{
    [JsonPropertyName("labels")]
    public required IReadOnlyList<FraudOutcomeLabelDto> Labels { get; init; }

    [JsonPropertyName("channel")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Channel { get; init; }
}

/// <summary>4.30.0 (#587): response from <c>POST fraud/outcomes</c>.</summary>
public sealed record FraudOutcomeBatchResponseDto
{
    [JsonPropertyName("accepted")]
    public int Accepted { get; init; }

    [JsonPropertyName("duplicates")]
    public int Duplicates { get; init; }
}

/// <summary>4.30.0 (#587): one pending outbox entry leased from <see cref="ISentomaruFraudOutcomeStore"/>.</summary>
public sealed record SentomaruPendingFraudOutcome(
    string Id,
    Guid? EvaluationId,
    string? TransactionId,
    string Outcome,
    DateTimeOffset LabeledAt,
    string? Channel,
    int Attempts);

/// <summary>
/// 4.30.0 (#587): consumer-owned outbox store for <see cref="SentomaruFraudOutcomeDispatcher"/>.
/// Implement over your existing SQL/NoSQL outbox table; the dispatcher handles batching by channel,
/// HTTP submission to Sentomaru <c>POST fraud/outcomes</c>, permanent 4xx classification and exponential backoff.
/// </summary>
public interface ISentomaruFraudOutcomeStore
{
    Task<IReadOnlyList<SentomaruPendingFraudOutcome>> LeaseDueAsync(int maxBatch, CancellationToken cancellationToken = default);
    Task MarkSentAsync(IReadOnlyList<string> ids, CancellationToken cancellationToken = default);
    Task MarkFailedAsync(IReadOnlyList<string> ids, int httpStatus, string? errorCode, DateTimeOffset nextAttemptAt, bool permanent, CancellationToken cancellationToken = default);
}

/// <summary>4.30.0 (#587): options for <see cref="SentomaruFraudOutcomeDispatcher"/>.</summary>
public sealed class SentomaruFraudOutcomeDispatcherOptions
{
    public const string DefaultSectionName = "Sentomaru:FraudOutcomeDispatcher";

    /// <summary>Opt-in switch (false by default so hosts stay inert until explicitly enabled).</summary>
    public bool Enabled { get; set; }
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(30);
    public int BatchSize { get; set; } = 50;
    public int MaxAttempts { get; set; } = 6;
    public TimeSpan InitialBackoff { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan MaxBackoff { get; set; } = TimeSpan.FromMinutes(15);
}

/// <summary>Summary of one <see cref="SentomaruFraudOutcomeDispatcher.DispatchOnceAsync"/> tick.</summary>
public sealed record SentomaruFraudOutcomeDispatchReport(int Leased, int Sent, int FailedTransient, int FailedPermanent);

/// <summary>
/// 4.30.0 (#587): generic background outbox dispatcher that flushes pending fraud outcome labels from
/// <see cref="ISentomaruFraudOutcomeStore"/> to Sentomaru <c>POST fraud/outcomes</c>.
/// Groups labels by <c>Channel</c>, classifies 400/404/422 as permanent failures, retries 429/5xx/network
/// errors with exponential backoff, and never throws out of the background loop.
/// </summary>
public sealed class SentomaruFraudOutcomeDispatcher : BackgroundService
{
    private readonly ISentomaruFraudOutcomeStore _store;
    private readonly ISentomaruClient _client;
    private readonly IOptionsMonitor<SentomaruFraudOutcomeDispatcherOptions> _options;
    private readonly TimeProvider _clock;
    private readonly ISentomaruTelemetrySink _telemetry;
    private readonly ILogger<SentomaruFraudOutcomeDispatcher> _logger;

    public SentomaruFraudOutcomeDispatcher(
        ISentomaruFraudOutcomeStore store,
        ISentomaruClient client,
        IOptionsMonitor<SentomaruFraudOutcomeDispatcherOptions> options,
        ILogger<SentomaruFraudOutcomeDispatcher> logger,
        TimeProvider? clock = null,
        ISentomaruTelemetrySink? telemetry = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _clock = clock ?? TimeProvider.System;
        _telemetry = telemetry ?? new NullSentomaruTelemetrySink();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var opts = _options.CurrentValue;
            var delay = opts.PollInterval < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : opts.PollInterval;
            if (opts.Enabled)
            {
                try
                {
                    await DispatchOnceAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("Sentomaru fraud outcome dispatcher tick failed: {Type}.", ex.GetType().Name);
                }
            }

            try
            {
                await Task.Delay(delay, _clock, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    /// <summary>Executes a single lease-and-dispatch pass. Safe to call directly in tests or scheduled jobs.</summary>
    public async Task<SentomaruFraudOutcomeDispatchReport> DispatchOnceAsync(CancellationToken cancellationToken = default)
    {
        var opts = _options.CurrentValue;
        var batchSize = Math.Clamp(opts.BatchSize, 1, 500);
        var maxAttempts = Math.Clamp(opts.MaxAttempts, 1, 50);

        var due = await _store.LeaseDueAsync(batchSize, cancellationToken).ConfigureAwait(false);
        if (due.Count == 0)
            return new SentomaruFraudOutcomeDispatchReport(0, 0, 0, 0);

        int sent = 0, failedTransient = 0, failedPermanent = 0;

        foreach (var group in due.GroupBy(x => x.Channel, StringComparer.Ordinal))
        {
            var items = group.ToList();
            var ids = items.Select(x => x.Id).ToArray();
            var request = new FraudOutcomeBatchRequestDto
            {
                Channel = group.Key,
                Labels = items.Select(x => new FraudOutcomeLabelDto
                {
                    EvaluationId = x.EvaluationId,
                    TransactionId = x.TransactionId,
                    Outcome = x.Outcome,
                    LabeledAt = x.LabeledAt,
                }).ToArray(),
            };

            var result = await _client.RecordFraudOutcomesAsync(request, cancellationToken).ConfigureAwait(false);
            if (result.Succeeded)
            {
                await _store.MarkSentAsync(ids, cancellationToken).ConfigureAwait(false);
                sent += items.Count;
                _telemetry.OnFraudOutcomeDispatch("sent", items.Count);
                continue;
            }

            var isPermanentStatus = result.StatusCode is 400 or 404 or 422;
            var permanentIds = new List<string>();
            var transientGroups = new Dictionary<int, List<string>>();

            foreach (var item in items)
            {
                var nextAttemptNumber = item.Attempts + 1;
                if (isPermanentStatus || nextAttemptNumber >= maxAttempts)
                    permanentIds.Add(item.Id);
                else
                {
                    if (!transientGroups.TryGetValue(item.Attempts, out var list))
                        transientGroups[item.Attempts] = list = [];
                    list.Add(item.Id);
                }
            }

            var now = _clock.GetUtcNow();
            if (permanentIds.Count > 0)
            {
                await _store.MarkFailedAsync(permanentIds, result.StatusCode, result.ErrorCode, now, permanent: true, cancellationToken).ConfigureAwait(false);
                failedPermanent += permanentIds.Count;
                _telemetry.OnFraudOutcomeDispatch("failed_permanent", permanentIds.Count);
            }

            foreach (var (attempts, retryIds) in transientGroups)
            {
                var nextAt = now.Add(ComputeBackoff(attempts, opts.InitialBackoff, opts.MaxBackoff));
                await _store.MarkFailedAsync(retryIds, result.StatusCode, result.ErrorCode, nextAt, permanent: false, cancellationToken).ConfigureAwait(false);
                failedTransient += retryIds.Count;
                _telemetry.OnFraudOutcomeDispatch("failed_transient", retryIds.Count);
            }
        }

        return new SentomaruFraudOutcomeDispatchReport(due.Count, sent, failedTransient, failedPermanent);
    }

    internal static TimeSpan ComputeBackoff(int attemptsSoFar, TimeSpan initial, TimeSpan max)
    {
        var baseSeconds = Math.Max(1.0, initial.TotalSeconds);
        var capSeconds = Math.Max(baseSeconds, max.TotalSeconds);
        var exp = Math.Clamp(attemptsSoFar, 0, 20);
        var seconds = Math.Min(baseSeconds * Math.Pow(2, exp), capSeconds);
        return TimeSpan.FromSeconds(seconds);
    }
}
