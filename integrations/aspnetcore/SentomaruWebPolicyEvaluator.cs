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
    WebEvaluationResponseDto? Response = null)
{
    public bool RequiresStepUp => Response is { IsEnforced: true };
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

    public async Task<WebPolicyEvaluationOutcome> EvaluateAsync(
        string? origin,
        string operation,
        IEnumerable<(string SignalId, string State)> signals,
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
                return new WebPolicyEvaluationOutcome("dropped");
            }

            var request = SentomaruWeb.TryBuild(operation, signals);
            if (request is null)
            {
                telemetry.OnWebPolicy("not_built", operation, app);
                return new WebPolicyEvaluationOutcome("not_built");
            }

            using var timeout = new CancellationTokenSource(Math.Clamp(cfg.PolicyTimeoutMilliseconds, 100, 30_000));
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);

            var result = await site.Client.EvaluateWebAsync(
                request,
                new WebEvaluationOptions { AcceptEnforce = site.AcceptEnforce },
                linked.Token).ConfigureAwait(false);

            if (!result.Succeeded || result.Value is not { } answer)
            {
                var outcomeCode = result.StatusCode == 502 && result.ErrorCode == "invalid-response"
                    ? "invalid_response"
                    : result.StatusCode > 0 ? "http_error" : "error";
                telemetry.OnWebPolicy(outcomeCode, operation, app);
                return new WebPolicyEvaluationOutcome(outcomeCode, result.StatusCode);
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
            return new WebPolicyEvaluationOutcome("timeout");
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebPolicy("error", operation, app);
            logger.LogWarning("Sentomaru web policy evaluation failed ({ExceptionType}).", ex.GetType().Name);
            return new WebPolicyEvaluationOutcome("error");
        }
    }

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
