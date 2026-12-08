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
    ILogger<SentomaruWebSessionGuard> logger) : ISentomaruWebSessionGuard, IDisposable
{
    private readonly ConcurrentDictionary<string, RateLimiter> _limiters = new(StringComparer.OrdinalIgnoreCase);

    public string? DeriveSessionRef(SentomaruWebSessionOwner owner)
    {
        var key = optionsMonitor.CurrentValue.SessionPseudonymKey;
        if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(owner.SubjectId) || string.IsNullOrWhiteSpace(owner.SessionId))
            return null;
        return SentomaruWebPseudonym.Derive(key, "session", owner.TenantId ?? "-", owner.SubjectId, owner.SessionId);
    }

    public string? DeriveSubjectRef(SentomaruWebSessionOwner owner)
    {
        var key = optionsMonitor.CurrentValue.SessionPseudonymKey;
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
            return new WebSessionGuardOutcome(result.StatusCode, result.Succeeded, Outcome: result.Value?.Outcome ?? result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("key_error", site.App);
            logger.LogDebug("Sentomaru web session key registration failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: "error");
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
            return new WebSessionGuardOutcome(result.StatusCode, result.Succeeded, Outcome: result.Succeeded ? "deleted" : result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("key_delete_error", site.App);
            logger.LogDebug("Sentomaru web session key deletion failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: "error");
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
                Outcome: result.Succeeded ? "issued" : result.ErrorCode,
                Nonce: result.Value?.Nonce,
                ExpiresInSeconds: result.Value?.ExpiresInSeconds ?? 0);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("nonce_error", site.App);
            logger.LogDebug("Sentomaru web session nonce issuance failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: "error");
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
        using var permit = _limiters.GetOrAdd(site.App, _ => new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, cfg.MaxPerMinutePerSite),
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        })).AttemptAcquire();
        if (!permit.IsAcquired)
        {
            telemetry.OnWebSessionProof("dropped", site.App);
            return new WebSessionGuardOutcome(0, false, Outcome: "dropped");
        }

        try
        {
            var result = await site.Client.CheckWebSessionProofAsync(proof, cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded || result.Value is not { } answer)
            {
                telemetry.OnWebSessionProof("proof_error", site.App);
                return new WebSessionGuardOutcome(result.StatusCode, false, Outcome: result.ErrorCode ?? "error");
            }

            telemetry.OnWebSessionProof(answer.State ?? "unknown", site.App);

            WebPolicyEvaluationOutcome? policy = null;
            if (site.PolicyEnabled && answer.Signals.Count > 0)
            {
                var signals = answer.Signals.Select(s => (s.SignalId, s.State)).ToArray();
                if (evaluatePolicySync)
                    policy = await policyEvaluator.EvaluateAsync(owner.Origin, policyOperation, signals, cancellationToken).ConfigureAwait(false);
                else
                    policyEvaluator.Observe(owner.Origin, policyOperation, signals);
            }

            return new WebSessionGuardOutcome(result.StatusCode, true, answer.State, answer.Outcome, Policy: policy);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnWebSessionProof("proof_error", site.App);
            logger.LogDebug("Sentomaru web session proof check failed ({Type}).", ex.GetType().Name);
            return new WebSessionGuardOutcome(0, false, Outcome: "error");
        }
    }

    public void Dispose()
    {
        foreach (var limiter in _limiters.Values)
            limiter.Dispose();
    }
}
