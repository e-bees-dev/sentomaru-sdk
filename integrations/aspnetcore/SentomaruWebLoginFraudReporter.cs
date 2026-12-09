using System.Collections.Concurrent;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// ExampleBackend#1837: one web login or transaction report for <see cref="ISentomaruWebLoginFraudReporter"/>. Same fields as the positional methods,
/// plus <see cref="IpAddress"/> and <see cref="ClientUserAgent"/>, which go through <see cref="SentomaruFraud.WithSessionSignals"/>: a value
/// the server could not read (an address that does not parse, a user agent over its limit) is dropped instead of sent, so the evaluation is
/// never lost to a 400.
/// </summary>
public sealed record SentomaruWebLoginReport(string? Origin, string SubjectId, string Operation)
{
    public string? TenantId { get; init; }
    public string BrowserClass { get; init; } = "web";
    public string? ChallengeResult { get; init; }
    public FraudSessionSignalsDto? SessionSignals { get; init; }
    public string? TransactionId { get; init; }
    public string? SubjectLabel { get; init; }
    public string? Platform { get; init; }
    public string? AttestationLevel { get; init; }
    public FraudTransactionSignalsDto? TransactionSignals { get; init; }

    /// <summary>The client address the backend saw (validated, dropped when it does not parse).</summary>
    public string? IpAddress { get; init; }

    /// <summary>The User-Agent the backend saw (validated, dropped when over the server's limit).</summary>
    public string? ClientUserAgent { get; init; }
}

/// <summary>
/// 4.29.0 (#587): fail-open, rate-limited multi-site login fraud reporter wrapping <c>POST fraud/evaluations</c>.
/// Computes <see cref="SentomaruFraud.WebDeviceId"/> and attaches declared web/session signals with zero PII logged.
/// </summary>
public interface ISentomaruWebLoginFraudReporter
{
    void ObserveLogin(string? origin, string subjectId, string operation, string? tenantId = null,
        string browserClass = "web", string? challengeResult = null, FraudSessionSignalsDto? sessionSignals = null, string? transactionId = null,
        string? subjectLabel = null, string? platform = null, string? attestationLevel = null, FraudTransactionSignalsDto? transactionSignals = null);

    Task<string> ReportLoginAsync(string? origin, string subjectId, string operation, string? tenantId = null,
        string browserClass = "web", string? challengeResult = null, FraudSessionSignalsDto? sessionSignals = null, string? transactionId = null,
        CancellationToken cancellationToken = default, string? subjectLabel = null, string? platform = null, string? attestationLevel = null,
        FraudTransactionSignalsDto? transactionSignals = null);

    /// <summary>ExampleBackend#1837: fire-and-forget form of <see cref="ReportLoginAsync(SentomaruWebLoginReport, CancellationToken)"/>.</summary>
    void ObserveLogin(SentomaruWebLoginReport report) =>
        ObserveLogin(report.Origin, report.SubjectId, report.Operation, report.TenantId, report.BrowserClass, report.ChallengeResult,
            report.SessionSignals, report.TransactionId, report.SubjectLabel, report.Platform, report.AttestationLevel, report.TransactionSignals);

    /// <summary>
    /// ExampleBackend#1837: reports one login or transaction with the client address and User-Agent validated like
    /// <see cref="SentomaruFraud.WithSessionSignals"/>. The built-in reporter implements it; the default only forwards to the positional form
    /// (dropping <see cref="SentomaruWebLoginReport.IpAddress"/> and <see cref="SentomaruWebLoginReport.ClientUserAgent"/>).
    /// </summary>
    Task<string> ReportLoginAsync(SentomaruWebLoginReport report, CancellationToken cancellationToken = default) =>
        ReportLoginAsync(report.Origin, report.SubjectId, report.Operation, report.TenantId, report.BrowserClass, report.ChallengeResult,
            report.SessionSignals, report.TransactionId, cancellationToken, report.SubjectLabel, report.Platform, report.AttestationLevel,
            report.TransactionSignals);
}

internal sealed class SentomaruWebLoginFraudReporter(
    ISentomaruSiteRouter router,
    IOptionsMonitor<SentomaruWebSitesOptions> optionsMonitor,
    ISentomaruTelemetrySink telemetry,
    ILogger<SentomaruWebLoginFraudReporter> logger) : ISentomaruWebLoginFraudReporter, IDisposable
{
    private readonly ConcurrentDictionary<string, RateLimiter> _limiters = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, RateLimiter> _concurrency = new(StringComparer.OrdinalIgnoreCase);

    public void ObserveLogin(SentomaruWebLoginReport report) =>
        _ = Task.Run(() => ReportLoginAsync(report, CancellationToken.None));

    public Task<string> ReportLoginAsync(
        string? origin,
        string subjectId,
        string operation,
        string? tenantId = null,
        string browserClass = "web",
        string? challengeResult = null,
        FraudSessionSignalsDto? sessionSignals = null,
        string? transactionId = null,
        CancellationToken cancellationToken = default,
        string? subjectLabel = null,
        string? platform = null,
        string? attestationLevel = null,
        FraudTransactionSignalsDto? transactionSignals = null) =>
        ReportLoginAsync(new SentomaruWebLoginReport(origin, subjectId, operation)
        {
            TenantId = tenantId,
            BrowserClass = browserClass,
            ChallengeResult = challengeResult,
            SessionSignals = sessionSignals,
            TransactionId = transactionId,
            SubjectLabel = subjectLabel,
            Platform = platform,
            AttestationLevel = attestationLevel,
            TransactionSignals = transactionSignals,
        }, cancellationToken);

    public void ObserveLogin(string? origin, string subjectId, string operation, string? tenantId = null,
        string browserClass = "web", string? challengeResult = null, FraudSessionSignalsDto? sessionSignals = null, string? transactionId = null,
        string? subjectLabel = null, string? platform = null, string? attestationLevel = null, FraudTransactionSignalsDto? transactionSignals = null) =>
        _ = Task.Run(() => ReportLoginAsync(origin, subjectId, operation, tenantId, browserClass, challengeResult, sessionSignals, transactionId,
            CancellationToken.None, subjectLabel, platform, attestationLevel, transactionSignals));

    public async Task<string> ReportLoginAsync(SentomaruWebLoginReport report, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        var (origin, subjectId, operation) = (report.Origin, report.SubjectId, report.Operation);
        var app = "";
        var cfg = optionsMonitor.CurrentValue;
        // ExampleBackend#1837: optional own deadline (also for ObserveLogin, which has no caller token). 0: off, as before.
        using var deadline = cfg.LoginFraudTimeoutMilliseconds > 0 ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken) : null;
        deadline?.CancelAfter(TimeSpan.FromMilliseconds(Math.Clamp(cfg.LoginFraudTimeoutMilliseconds, 100, 30_000)));
        var token = deadline?.Token ?? cancellationToken;
        try
        {
            var site = router.ResolveByOrigin(origin);
            if (site is null || !site.FraudEnabledFor(operation) || string.IsNullOrWhiteSpace(subjectId))
                return "disabled";

            app = site.App;
            // ExampleBackend#1837: optional in-flight limit, checked before the per-minute window so a refused call does not spend a window permit.
            using var inFlight = cfg.MaxConcurrentPerSite > 0
                ? _concurrency.GetOrAdd(app, _ => new ConcurrencyLimiter(new ConcurrencyLimiterOptions
                {
                    PermitLimit = cfg.MaxConcurrentPerSite,
                    QueueLimit = 0,
                })).AttemptAcquire()
                : null;
            if (inFlight is { IsAcquired: false })
            {
                telemetry.OnWebLoginFraud("dropped", operation, app);
                return "dropped";
            }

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

            var tenantPart = string.IsNullOrWhiteSpace(report.TenantId) ? "-" : report.TenantId.Replace('|', '_');
            var userPart = subjectId.Replace('|', '_');
            var classPart = string.IsNullOrWhiteSpace(report.BrowserClass) ? "web" : report.BrowserClass.Replace('|', '_');

            var request = new FraudEvaluationRequestDto
            {
                DeviceId = SentomaruFraud.WebDeviceId(tenantPart, userPart, classPart),
                SubjectId = subjectId,
                SubjectLabel = string.IsNullOrWhiteSpace(report.SubjectLabel) ? null : report.SubjectLabel.Trim(),
                TransactionId = string.IsNullOrWhiteSpace(report.TransactionId) ? null : report.TransactionId,
                SessionSignals = report.SessionSignals,
                TransactionSignals = report.TransactionSignals,
            }.WithContext(platform: report.Platform, attestationLevel: report.AttestationLevel, operation: operation);

            if (report.IpAddress is not null || report.ClientUserAgent is not null)
                request = request.WithSessionSignals(ipAddress: report.IpAddress, clientUserAgent: report.ClientUserAgent);

            if (!string.IsNullOrWhiteSpace(report.ChallengeResult))
                request = request.WithWebSignals(challengeResult: report.ChallengeResult);

            var result = await site.Client.EvaluateFraudAsync(request, token).ConfigureAwait(false);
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
        foreach (var limiter in _limiters.Values.Concat(_concurrency.Values))
            limiter.Dispose();
    }
}
