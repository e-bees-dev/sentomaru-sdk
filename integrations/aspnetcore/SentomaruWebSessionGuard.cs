using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.29.0 (#587): authenticated web session identity owned by the host backend (never browser-claimed).
/// Raw identifiers are HMAC-pseudonymized inside the SDK before any call to Sentomaru.
/// </summary>
public sealed record SentomaruWebSessionOwner(
    string? Origin,
    string SubjectId,
    string SessionId,
    string? TenantId = null);

/// <summary>4.29.0 (#587): fail-open outcome of a web session guard operation (register, delete, nonce or proof verification).</summary>
public sealed record WebSessionGuardOutcome(
    int StatusCode,
    bool Succeeded,
    string? State = null,
    string? Outcome = null,
    string? Nonce = null,
    int ExpiresInSeconds = 0,
    WebPolicyEvaluationOutcome? Policy = null)
{
    public bool RequiresStepUp => Policy is { RequiresStepUp: true };

    /// <summary>
    /// ExampleBackend#1837: the signals the proof check returned, unfiltered, for a host that decides on its own
    /// (<see cref="SentomaruWebSitesOptions.SessionProofPolicySignals"/> = <see cref="SentomaruSessionProofSignalForwarding.None"/>). Empty when
    /// the check did not answer.
    /// </summary>
    public IReadOnlyList<WebSignalDto> Signals { get; init; } = [];

    /// <summary>
    /// 4.40.0 (ExampleBackend#1837): type name of the exception that ended the call (for example <c>HttpRequestException</c>), <c>null</c> when none was
    /// thrown. Only the type name: no message, no stack.
    /// </summary>
    public string? ExceptionType { get; init; }
}

/// <summary>4.29.0 (#587): deterministic HMAC-SHA256 base64url pseudonym helper for Sentomaru sessionRef / subjectRef values.</summary>
public static class SentomaruWebPseudonym
{
    public static string Derive(string key, string domain, params string[] parts)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(domain);
        var payload = $"{domain}|{string.Join('|', parts)}";
        var hash = HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(payload));
        return Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}

/// <summary>
/// 4.33.0 (ExampleBackend#1805): optional DI-registered deriver overriding the default HMAC-SHA256 pseudonymization
/// of <c>sessionRef</c> and <c>subjectRef</c> (e.g. preserving existing <c>ws-</c>/<c>wu-</c> references in production).
/// </summary>
public interface ISentomaruSessionRefDeriver
{
    string? DeriveSessionRef(SentomaruWebSessionOwner owner);
    string? DeriveSubjectRef(SentomaruWebSessionOwner owner);
}

/// <summary>
/// 4.29.0 (#587): multi-site, fail-open web session proof guard. Handles HMAC pseudonymization, session key lifecycle,
/// nonce issuance, RFC 9421 proof verification and automatic forwarding of the returned session signals to <see cref="ISentomaruWebPolicyEvaluator"/>.
/// </summary>
public interface ISentomaruWebSessionGuard
{
    string? DeriveSessionRef(SentomaruWebSessionOwner owner);
    string? DeriveSubjectRef(SentomaruWebSessionOwner owner);
    WebSessionProofRequestDto? PrepareProof(SentomaruWebSessionOwner owner, HttpRequest request, ReadOnlyMemory<byte> body = default);
    Task<WebSessionGuardOutcome> RegisterKeyAsync(SentomaruWebSessionOwner owner, string keyId, string publicKeyBase64,
        string keyOrigin = "webcrypto", int? coseAlgorithm = null, long? signCount = null, CancellationToken cancellationToken = default);
    Task<WebSessionGuardOutcome> DeleteKeyAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default);
    Task<WebSessionGuardOutcome> IssueNonceAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default);
    Task<WebSessionGuardOutcome> VerifyProofAsync(SentomaruWebSessionOwner owner, WebSessionProofRequestDto proof,
        string policyOperation = "web_session", bool evaluatePolicySync = false, CancellationToken cancellationToken = default);
}

internal sealed class SentomaruWebSessionGuard(
    ISentomaruSiteRouter router,
    ISentomaruWebPolicyEvaluator policyEvaluator,
    IOptionsMonitor<SentomaruWebSitesOptions> optionsMonitor,
    ISentomaruTelemetrySink telemetry,
    ILogger<SentomaruWebSessionGuard> logger,
    ISentomaruSessionRefDeriver? customDeriver = null) : ISentomaruWebSessionGuard, IDisposable
{
    private readonly ConcurrentDictionary<string, RateLimiter> _limiters = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, RateLimiter> _concurrency = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>ExampleBackend#1837: the session-proof contract (signal ids and states) that <see cref="SentomaruSessionProofSignalForwarding.Contract"/> keeps.</summary>
    internal static readonly IReadOnlySet<string> ContractSignals = new HashSet<string>(StringComparer.Ordinal)
    {
        SentomaruWebSignals.SessionKeyMissing, SentomaruWebSignals.CookieReplayNoProof, SentomaruWebSignals.SessionKeyNewForAccount,
    };

    internal static readonly IReadOnlySet<string> ContractStates = new HashSet<string>(StringComparer.Ordinal)
    {
        SentomaruWebSignalStates.Detected, SentomaruWebSignalStates.NotDetected, SentomaruWebSignalStates.Unknown,
    };

    internal static (string SignalId, string State)[] ForwardedSignals(IReadOnlyList<WebSignalDto> signals, SentomaruSessionProofSignalForwarding mode) =>
        mode switch
        {
            SentomaruSessionProofSignalForwarding.None => [],
            SentomaruSessionProofSignalForwarding.Contract => signals
                .Where(s => s.SignalId is not null && ContractSignals.Contains(s.SignalId) && s.State is not null && ContractStates.Contains(s.State))
                .Select(s => (s.SignalId, s.State)).ToArray(),
            _ => signals.Select(s => (s.SignalId, s.State)).ToArray(),
        };

    public string? DeriveSessionRef(SentomaruWebSessionOwner owner)
    {
        if (customDeriver is not null)
        {
            var derived = customDeriver.DeriveSessionRef(owner);
            return string.IsNullOrWhiteSpace(derived) ? null : derived;
        }
        var opts = optionsMonitor.CurrentValue;
        if (opts.SessionRefDeriver is not null)
        {
            var derived = opts.SessionRefDeriver(owner);
            return string.IsNullOrWhiteSpace(derived) ? null : derived;
        }
        var key = opts.SessionPseudonymKey;
        if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(owner.SubjectId) || string.IsNullOrWhiteSpace(owner.SessionId))
            return null;
        return SentomaruWebPseudonym.Derive(key, "session", owner.TenantId ?? "-", owner.SubjectId, owner.SessionId);
    }

    public string? DeriveSubjectRef(SentomaruWebSessionOwner owner)
    {
        if (customDeriver is not null)
        {
            var derived = customDeriver.DeriveSubjectRef(owner);
            return string.IsNullOrWhiteSpace(derived) ? null : derived;
        }
        var opts = optionsMonitor.CurrentValue;
        if (opts.SubjectRefDeriver is not null)
        {
            var derived = opts.SubjectRefDeriver(owner);
            return string.IsNullOrWhiteSpace(derived) ? null : derived;
        }
        var key = opts.SessionPseudonymKey;
        if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(owner.SubjectId))
            return null;
        return SentomaruWebPseudonym.Derive(key, "subject", owner.TenantId ?? "-", owner.SubjectId);
    }

    public WebSessionProofRequestDto? PrepareProof(SentomaruWebSessionOwner owner, HttpRequest request, ReadOnlyMemory<byte> body = default)
    {
        var sessionRef = DeriveSessionRef(owner);
        return sessionRef is null ? null : SentomaruWebSession.ProofFrom(request, sessionRef, body.Span);
    }

    public async Task<WebSessionGuardOutcome> RegisterKeyAsync(
        SentomaruWebSessionOwner owner,
        string keyId,
        string publicKeyBase64,
        string keyOrigin = "webcrypto",
        int? coseAlgorithm = null,
        long? signCount = null,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { SessionProofEnabled: true }) return new WebSessionGuardOutcome(0, false, Outcome: "disabled");
        var sessionRef = DeriveSessionRef(owner);
        if (sessionRef is null) return new WebSessionGuardOutcome(0, false, Outcome: "missing_pseudonym_key");

        try
        {
            var result = await site.Client.RegisterWebSessionKeyAsync(new WebSessionKeyRequestDto
            {
                SessionRef = sessionRef,
                SubjectRef = DeriveSubjectRef(owner),
                KeyOrigin = keyOrigin,
                KeyId = keyId,
                PublicKey = publicKeyBase64,
                CoseAlgorithm = coseAlgorithm,
                SignCount = signCount,
            }, cancellationToken).ConfigureAwait(false);
            telemetry.OnWebSessionProof(result.Succeeded ? "key_registered" : "key_error", site.App);
            return new WebSessionGuardOutcome(result.StatusCode, result.Succeeded, Outcome: Thrown(result.ExceptionType, result.Value?.Outcome ?? result.ErrorCode))
                { ExceptionType = result.ExceptionType };
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("key_error", site.App);
            logger.LogDebug("Sentomaru web session key registration failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: ExceptionOutcome()) { ExceptionType = ex.GetType().Name };
        }
    }

    public async Task<WebSessionGuardOutcome> DeleteKeyAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { SessionProofEnabled: true }) return new WebSessionGuardOutcome(0, false, Outcome: "disabled");
        var sessionRef = DeriveSessionRef(owner);
        if (sessionRef is null) return new WebSessionGuardOutcome(0, false, Outcome: "missing_pseudonym_key");

        try
        {
            var result = await site.Client.DeleteWebSessionKeyAsync(sessionRef, cancellationToken).ConfigureAwait(false);
            telemetry.OnWebSessionProof(result.Succeeded ? "key_deleted" : "key_delete_error", site.App);
            return new WebSessionGuardOutcome(result.StatusCode, result.Succeeded, Outcome: result.Succeeded ? "deleted" : Thrown(result.ExceptionType, result.ErrorCode))
                { ExceptionType = result.ExceptionType };
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("key_delete_error", site.App);
            logger.LogDebug("Sentomaru web session key deletion failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: ExceptionOutcome()) { ExceptionType = ex.GetType().Name };
        }
    }

    public async Task<WebSessionGuardOutcome> IssueNonceAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { SessionProofEnabled: true }) return new WebSessionGuardOutcome(0, false, Outcome: "disabled");
        var sessionRef = DeriveSessionRef(owner);
        if (sessionRef is null) return new WebSessionGuardOutcome(0, false, Outcome: "missing_pseudonym_key");

        try
        {
            var result = await site.Client.IssueWebSessionNonceAsync(sessionRef, cancellationToken).ConfigureAwait(false);
            telemetry.OnWebSessionProof(result.Succeeded ? "nonce_issued" : "nonce_error", site.App);
            return new WebSessionGuardOutcome(
                result.StatusCode,
                result.Succeeded,
                Outcome: result.Succeeded ? "issued" : Thrown(result.ExceptionType, result.ErrorCode),
                Nonce: result.Value?.Nonce,
                ExpiresInSeconds: result.Value?.ExpiresInSeconds ?? 0) { ExceptionType = result.ExceptionType };
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("nonce_error", site.App);
            logger.LogDebug("Sentomaru web session nonce issuance failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: ExceptionOutcome()) { ExceptionType = ex.GetType().Name };
        }
    }

    public async Task<WebSessionGuardOutcome> VerifyProofAsync(
        SentomaruWebSessionOwner owner,
        WebSessionProofRequestDto proof,
        string policyOperation = "web_session",
        bool evaluatePolicySync = false,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { SessionProofEnabled: true }) return new WebSessionGuardOutcome(0, false, Outcome: "disabled");

        var cfg = optionsMonitor.CurrentValue;
        // ExampleBackend#1837: optional in-flight limit, checked before the per-minute window so a refused call does not spend a window permit.
        using var inFlight = cfg.MaxConcurrentPerSite > 0
            ? _concurrency.GetOrAdd(site.App, _ => new ConcurrencyLimiter(new ConcurrencyLimiterOptions
            {
                PermitLimit = cfg.MaxConcurrentPerSite,
                QueueLimit = 0,
            })).AttemptAcquire()
            : null;
        if (inFlight is { IsAcquired: false })
        {
            telemetry.OnWebSessionProof("dropped", site.App);
            return Unverified(cfg, policyOperation, 0, "dropped");
        }

        // 4.40.0 (ExampleBackend#1837): SessionProofMaxPerMinutePerSite = 0 turns the proof window off; null keeps MaxPerMinutePerSite (4.39.0).
        var proofWindow = cfg.SessionProofMaxPerMinutePerSite ?? cfg.MaxPerMinutePerSite;
        using var permit = cfg.SessionProofMaxPerMinutePerSite == 0
            ? null
            : _limiters.GetOrAdd(site.App, _ => new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
            {
                PermitLimit = Math.Max(1, proofWindow),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            })).AttemptAcquire();
        if (permit is { IsAcquired: false })
        {
            telemetry.OnWebSessionProof("dropped", site.App);
            return Unverified(cfg, policyOperation, 0, "dropped");
        }

        try
        {
            var result = await site.Client.CheckWebSessionProofAsync(proof, cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded || result.Value is not { } answer)
            {
                telemetry.OnWebSessionProof("proof_error", site.App);
                return Unverified(cfg, policyOperation, result.StatusCode, Thrown(result.ExceptionType, result.ErrorCode ?? "error")!)
                    with { ExceptionType = result.ExceptionType };
            }

            telemetry.OnWebSessionProof(answer.State ?? "unknown", site.App);

            WebPolicyEvaluationOutcome? policy = null;
            var signals = ForwardedSignals(answer.Signals, cfg.SessionProofPolicySignals);
            if (site.PolicyEnabled && signals.Length > 0)
            {
                if (evaluatePolicySync)
                    policy = await policyEvaluator.EvaluateAsync(owner.Origin, policyOperation, signals, cancellationToken).ConfigureAwait(false);
                else
                    policyEvaluator.Observe(owner.Origin, policyOperation, signals);
            }

            return new WebSessionGuardOutcome(result.StatusCode, true, answer.State, answer.Outcome, Policy: policy) { Signals = answer.Signals };
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("proof_error", site.App);
            logger.LogDebug("Sentomaru web session proof check failed ({Type}).", ex.GetType().Name);
            return Unverified(cfg, policyOperation, 0, ExceptionOutcome()) with { ExceptionType = ex.GetType().Name };
        }
    }

    private string ExceptionOutcome() => optionsMonitor.CurrentValue.SessionGuardExceptionOutcome ? "exception" : "error";

    /// <summary>4.40.0: with <see cref="SentomaruWebSitesOptions.SessionGuardExceptionOutcome"/>, a call the client ended in an exception
    /// reports <c>exception</c>; otherwise the 4.39.0 outcome.</summary>
    private string? Thrown(string? exceptionType, string? outcome) =>
        exceptionType is not null && optionsMonitor.CurrentValue.SessionGuardExceptionOutcome ? "exception" : outcome;

    /// <summary>A proof that could not be checked requires step-up when the operation is <c>FailClosed</c>.</summary>
    private static WebSessionGuardOutcome Unverified(SentomaruWebSitesOptions cfg, string operation, int status, string outcome) =>
        new(status, false, Outcome: outcome,
            Policy: cfg.OperationResilience is not null && cfg.OperationResilience.TryGetValue(operation, out var mode)
                && mode == SentomaruResilienceMode.FailClosed
                ? new WebPolicyEvaluationOutcome(outcome, status, null, FailClosedTriggered: true)
                : null);

    public void Dispose()
    {
        foreach (var limiter in _limiters.Values.Concat(_concurrency.Values))
            limiter.Dispose();
    }
}
