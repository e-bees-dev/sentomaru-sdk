using System.Collections.Concurrent;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.28.0 (#587): fail-open result of a multi-site web policy evaluation.
/// Check <see cref="RequiresStepUp"/> to apply enforced step-up challenges when the site has <c>AcceptEnforce</c> enabled.
/// </summary>
public sealed record WebPolicyEvaluationOutcome(
    string Outcome,
    int StatusCode = 0,
    WebEvaluationResponseDto? Response = null,
    bool FailClosedTriggered = false)
{
    public bool RequiresStepUp => Response is { IsEnforced: true } || FailClosedTriggered;
}

/// <summary>
/// 4.28.0 (#587): fail-open, rate-limited, multi-site evaluator for <c>POST /v1/{org}/{app}/{env}/web/evaluations</c>.
/// Supports both fire-and-forget shadow observation (<see cref="Observe"/>) and awaitable v1/v2 evaluation (<see cref="EvaluateAsync"/>).
/// </summary>
public interface ISentomaruWebPolicyEvaluator
{
    /// <summary>Dispatches a background evaluation and returns immediately. Never throws.</summary>
    void Observe(string? origin, string operation, IEnumerable<(string SignalId, string State)> signals);

    /// <summary>Evaluates web signals for the scope owning <paramref name="origin"/>. Fail-open: never throws.</summary>
    Task<WebPolicyEvaluationOutcome> EvaluateAsync(
        string? origin,
        string operation,
        IEnumerable<(string SignalId, string State)> signals,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// 4.42.0 (Plano 46 / W-B12, w191): as above, with the trusted edge's ASN as the <c>asn</c> member, sent only to a site with <c>AcceptEnforce</c>
    /// (contract v2). The default implementation ignores the ASN, so an existing implementation keeps compiling and behaving as before.
    /// </summary>
    Task<WebPolicyEvaluationOutcome> EvaluateAsync(
        string? origin,
        string operation,
        IEnumerable<(string SignalId, string State)> signals,
        long? asn,
        CancellationToken cancellationToken = default) => EvaluateAsync(origin, operation, signals, cancellationToken);
}

internal sealed class SentomaruWebPolicyEvaluator(
    ISentomaruSiteRouter router,
    IOptionsMonitor<SentomaruWebSitesOptions> optionsMonitor,
    ISentomaruTelemetrySink telemetry,
    ILogger<SentomaruWebPolicyEvaluator> logger) : ISentomaruWebPolicyEvaluator, IDisposable
{
    private readonly ConcurrentDictionary<string, RateLimiter> _limiters = new(StringComparer.OrdinalIgnoreCase);

    public void Observe(string? origin, string operation, IEnumerable<(string SignalId, string State)> signals)
    {
        var snapshot = signals as IReadOnlyList<(string SignalId, string State)> ?? signals.ToArray();
        _ = Task.Run(() => EvaluateAsync(origin, operation, snapshot, CancellationToken.None));
    }

    public Task<WebPolicyEvaluationOutcome> EvaluateAsync(
        string? origin,
        string operation,
        IEnumerable<(string SignalId, string State)> signals,
        CancellationToken cancellationToken = default) => EvaluateAsync(origin, operation, signals, asn: null, cancellationToken);

    public async Task<WebPolicyEvaluationOutcome> EvaluateAsync(
        string? origin,
        string operation,
        IEnumerable<(string SignalId, string State)> signals,
        long? asn,
        CancellationToken cancellationToken = default)
    {
        var app = "";
        try
        {
            var site = router.ResolveByOrigin(origin);
            if (site is not { PolicyEnabled: true })
                return new WebPolicyEvaluationOutcome("disabled");

            app = site.App;
            var cfg = optionsMonitor.CurrentValue;
            using var permit = _limiters.GetOrAdd(app, _ => NewLimiter(cfg.MaxPerMinutePerSite)).AttemptAcquire();
            if (!permit.IsAcquired)
            {
                telemetry.OnWebPolicy("dropped", operation, app);
                return new WebPolicyEvaluationOutcome("dropped", FailClosedTriggered: IsFailClosed(cfg, operation));
            }

            var request = SentomaruWeb.TryBuild(operation, signals);
            if (request is null)
            {
                telemetry.OnWebPolicy("not_built", operation, app);
                return new WebPolicyEvaluationOutcome("not_built", FailClosedTriggered: IsFailClosed(cfg, operation));
            }

            // 4.42.0 (w191): the ASN goes only to a v2 site (the client also drops it from a v1 call).
            if (asn is { } declaredAsn && site.AcceptEnforce) request = request with { Asn = declaredAsn };

            var deadlineMs = Math.Clamp(cfg.PolicyTimeoutMilliseconds, 100, 30_000);
            // 4.44.2: started BEFORE the deadline is armed, so it can never read less than the client's own deadline once that fired.
            var elapsed = System.Diagnostics.Stopwatch.StartNew();
            using var timeout = new CancellationTokenSource(deadlineMs);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);

            var result = await site.Client.EvaluateWebAsync(
                request,
                new WebEvaluationOptions { AcceptEnforce = site.AcceptEnforce },
                linked.Token).ConfigureAwait(false);

            if (!result.Succeeded || result.Value is not { } answer)
            {
                // 4.44.1: the client arms its own per-call deadline at the same instant; on a starved thread pool its timer can fire
                // first and come back as a 503 failure. Once this evaluator's deadline has passed, the outcome is a timeout either way.
                // 4.44.2: the evaluator's timer can still be a few ms from firing when the client's has fired (CI, 10/12/2026); the elapsed time decides too.
                if ((timeout.IsCancellationRequested || elapsed.ElapsedMilliseconds >= deadlineMs) && !cancellationToken.IsCancellationRequested)
                {
                    telemetry.OnWebPolicy("timeout", operation, app);
                    return new WebPolicyEvaluationOutcome("timeout", 0, null, IsFailClosed(cfg, operation));
                }

                var outcomeCode = result.StatusCode == 502 && result.ErrorCode == "invalid-response"
                    ? "invalid_response"
                    : result.StatusCode > 0 ? "http_error" : "error";
                telemetry.OnWebPolicy(outcomeCode, operation, app);
                var failClosed = IsFailClosed(cfg, operation);
                return new WebPolicyEvaluationOutcome(outcomeCode, result.StatusCode, null, failClosed);
            }

            var outcome = answer.IsEnforced ? "enforced" : "200";
            telemetry.OnWebPolicy(outcome, operation, app);
            var declared = string.Join(",", request.Signals.Select(s => $"{s.SignalId}={s.State}"));
            logger.LogInformation(
                "Sentomaru web policy: app={App} operation={Operation} signals={Signals} mode={Mode} evaluatedAction={EvaluatedAction} policyVersion={PolicyVersion} enforced={Enforced} rulesMatched={RulesMatched}",
                app, operation, declared, answer.Mode, answer.EvaluatedAction, answer.PolicyVersion, answer.IsEnforced,
                string.Join(",", answer.RulesMatched ?? []));
            return new WebPolicyEvaluationOutcome(outcome, result.StatusCode, answer);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebPolicy("timeout", operation, app);
            return new WebPolicyEvaluationOutcome("timeout", 0, null, IsFailClosed(optionsMonitor.CurrentValue, operation));
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebPolicy("error", operation, app);
            logger.LogWarning("Sentomaru web policy evaluation failed ({ExceptionType}).", ex.GetType().Name);
            return new WebPolicyEvaluationOutcome("error", 0, null, IsFailClosed(optionsMonitor.CurrentValue, operation));
        }
    }

    private static bool IsFailClosed(SentomaruWebSitesOptions cfg, string operation) =>
        cfg.OperationResilience is not null
        && cfg.OperationResilience.TryGetValue(operation, out var mode)
        && mode == SentomaruResilienceMode.FailClosed;

    private static FixedWindowRateLimiter NewLimiter(int permitLimit) => new(new FixedWindowRateLimiterOptions
    {
        PermitLimit = Math.Max(1, permitLimit),
        Window = TimeSpan.FromMinutes(1),
        QueueLimit = 0,
    });

    public void Dispose()
    {
        foreach (var limiter in _limiters.Values)
            limiter.Dispose();
    }
}
