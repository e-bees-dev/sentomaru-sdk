using System.Collections.Concurrent;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.29.0 (#587): fail-open, rate-limited multi-site login fraud reporter wrapping <c>POST fraud/evaluations</c>.
/// Computes <see cref="SentomaruFraud.WebDeviceId"/> and attaches declared web/session signals with zero PII logged.
/// </summary>
public interface ISentomaruWebLoginFraudReporter
{
    void ObserveLogin(string? origin, string subjectId, string operation, string? tenantId = null,
        string browserClass = "web", string? challengeResult = null, FraudSessionSignalsDto? sessionSignals = null, string? transactionId = null);

    Task<string> ReportLoginAsync(string? origin, string subjectId, string operation, string? tenantId = null,
        string browserClass = "web", string? challengeResult = null, FraudSessionSignalsDto? sessionSignals = null, string? transactionId = null,
        CancellationToken cancellationToken = default);
}

internal sealed class SentomaruWebLoginFraudReporter(
    ISentomaruSiteRouter router,
    IOptionsMonitor<SentomaruWebSitesOptions> optionsMonitor,
    ISentomaruTelemetrySink telemetry,
    ILogger<SentomaruWebLoginFraudReporter> logger) : ISentomaruWebLoginFraudReporter, IDisposable
{
    private readonly ConcurrentDictionary<string, RateLimiter> _limiters = new(StringComparer.OrdinalIgnoreCase);

    public void ObserveLogin(string? origin, string subjectId, string operation, string? tenantId = null,
        string browserClass = "web", string? challengeResult = null, FraudSessionSignalsDto? sessionSignals = null, string? transactionId = null) =>
        _ = Task.Run(() => ReportLoginAsync(origin, subjectId, operation, tenantId, browserClass, challengeResult, sessionSignals, transactionId, CancellationToken.None));

    public async Task<string> ReportLoginAsync(
        string? origin,
        string subjectId,
        string operation,
        string? tenantId = null,
        string browserClass = "web",
        string? challengeResult = null,
        FraudSessionSignalsDto? sessionSignals = null,
        string? transactionId = null,
        CancellationToken cancellationToken = default)
    {
        var app = "";
        try
        {
            var site = router.ResolveByOrigin(origin);
            if (site is not { LoginFraudEnabled: true } || string.IsNullOrWhiteSpace(subjectId))
                return "disabled";

            app = site.App;
            var cfg = optionsMonitor.CurrentValue;
            using var permit = _limiters.GetOrAdd(app, _ => new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
            {
                PermitLimit = Math.Max(1, cfg.MaxPerMinutePerSite),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            })).AttemptAcquire();
            if (!permit.IsAcquired)
            {
                telemetry.OnWebLoginFraud("dropped", operation, app);
                return "dropped";
            }

            var tenantPart = string.IsNullOrWhiteSpace(tenantId) ? "-" : tenantId.Replace('|', '_');
            var userPart = subjectId.Replace('|', '_');
            var classPart = string.IsNullOrWhiteSpace(browserClass) ? "web" : browserClass.Replace('|', '_');

            var request = new FraudEvaluationRequestDto
            {
                DeviceId = SentomaruFraud.WebDeviceId(tenantPart, userPart, classPart),
                SubjectId = subjectId,
                TransactionId = string.IsNullOrWhiteSpace(transactionId) ? null : transactionId,
                SessionSignals = sessionSignals,
            }.WithContext(operation: operation);

            if (!string.IsNullOrWhiteSpace(challengeResult))
                request = request.WithWebSignals(challengeResult: challengeResult);

            var result = await site.Client.EvaluateFraudAsync(request, cancellationToken).ConfigureAwait(false);
            var outcome = result.Succeeded ? "200" : "http_error";
            telemetry.OnWebLoginFraud(outcome, operation, app);
            return outcome;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebLoginFraud("timeout", operation, app);
            return "timeout";
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebLoginFraud("error", operation, app);
            logger.LogDebug("Sentomaru web login fraud submission failed ({Type}).", ex.GetType().Name);
            return "error";
        }
    }

    public void Dispose()
    {
        foreach (var limiter in _limiters.Values)
            limiter.Dispose();
    }
}
