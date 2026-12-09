using Microsoft.Extensions.Logging;

namespace Sentomaru.AspNetCore;

/// <summary>4.29.0 (#587): fail-open outcome of a passkey witness or reauth check.</summary>
public sealed record PasskeyWitnessOutcome(
    int StatusCode,
    bool Succeeded,
    string? Challenge = null,
    int ExpiresInSeconds = 0,
    bool Matched = false,
    bool UserVerified = false,
    bool ReauthSatisfied = false,
    long? ReauthAgeSeconds = null,
    string? State = null,
    string? Outcome = null);

/// <summary>
/// 4.29.0 (#587) + 4.33.0 (ExampleBackend#1805): multi-site, fail-open WebAuthn passkey witness wrapping
/// <c>web/session-keys</c> (<c>keyOrigin=passkey</c>), <c>web/passkey-challenges</c>, <c>web/passkey-proofs</c>
/// and <c>web/reauth-checks</c>. Supports both session-derived references and explicit per-credential references (e.g. <c>pk-...</c>).
/// </summary>
public interface ISentomaruPasskeyWitness
{
    Task<PasskeyWitnessOutcome> IssueChallengeAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default);

    Task<PasskeyWitnessOutcome> VerifyProofAsync(SentomaruWebSessionOwner owner, string rpId, IReadOnlyList<string> allowedOrigins,
        string authenticatorData, string clientDataJson, string signature, bool requireUserVerification = true,
        CancellationToken cancellationToken = default);

    Task<PasskeyWitnessOutcome> CheckReauthStepAsync(SentomaruWebSessionOwner owner, int maxAgeSeconds,
        CancellationToken cancellationToken = default);

    /// <summary>4.33.0 (ExampleBackend#1805): registers a passkey credential under an explicit credential reference (e.g. <c>pk-&lt;sha256&gt;</c>).</summary>
    Task<PasskeyWitnessOutcome> RegisterCredentialAsync(string? origin, string credentialRef, string keyId, string publicKeyBase64,
        string? subjectRef = null, int? coseAlgorithm = null, long? signCount = null, CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasskeyWitnessOutcome(501, false, Outcome: "not-implemented"));

    /// <summary>4.33.0 (ExampleBackend#1805): removes a registered passkey credential by its explicit credential reference.</summary>
    Task<PasskeyWitnessOutcome> RemoveCredentialAsync(string? origin, string credentialRef, CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasskeyWitnessOutcome(501, false, Outcome: "not-implemented"));

    /// <summary>
    /// ExampleBackend#1837: removes a passkey credential when no origin is at hand (e.g. the user deleted the passkey): in every site with
    /// <c>PasskeyEnabled</c> whose relying party id is <paramref name="rpId"/> (see <see cref="SentomaruResolvedSite.MatchesRpId"/>), or in every
    /// site with <c>PasskeyEnabled</c> when <paramref name="rpId"/> is null. One call per Sentomaru scope. Succeeds only when every call did;
    /// <c>Outcome</c> is <c>removed</c>, <c>partial</c>, the first error code, or <c>disabled</c> when no site matched.
    /// </summary>
    Task<PasskeyWitnessOutcome> RemoveCredentialEverywhereAsync(string credentialRef, string? rpId = null, CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasskeyWitnessOutcome(501, false, Outcome: "not-implemented"));

    /// <summary>4.33.0 (ExampleBackend#1805): issues a WebAuthn passkey challenge for an explicit credential reference.</summary>
    Task<PasskeyWitnessOutcome> IssueChallengeForCredentialAsync(string? origin, string credentialRef, CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasskeyWitnessOutcome(501, false, Outcome: "not-implemented"));

    /// <summary>4.33.0 (ExampleBackend#1805): verifies a WebAuthn passkey assertion for an explicit credential reference.</summary>
    Task<PasskeyWitnessOutcome> VerifyProofForCredentialAsync(string? origin, string credentialRef, string rpId, IReadOnlyList<string> allowedOrigins,
        string authenticatorData, string clientDataJson, string signature, bool requireUserVerification = true,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasskeyWitnessOutcome(501, false, Outcome: "not-implemented"));

    /// <summary>4.33.0 (ExampleBackend#1805): checks recent passkey reauthentication for an explicit credential reference.</summary>
    Task<PasskeyWitnessOutcome> CheckReauthStepForCredentialAsync(string? origin, string credentialRef, int maxAgeSeconds,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasskeyWitnessOutcome(501, false, Outcome: "not-implemented"));
}

internal sealed class SentomaruPasskeyWitness(
    ISentomaruSiteRouter router,
    ISentomaruWebSessionGuard sessionGuard,
    ISentomaruTelemetrySink telemetry,
    ILogger<SentomaruPasskeyWitness> logger) : ISentomaruPasskeyWitness
{
    public Task<PasskeyWitnessOutcome> IssueChallengeAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default)
    {
        var sessionRef = sessionGuard.DeriveSessionRef(owner);
        return sessionRef is null
            ? Task.FromResult(new PasskeyWitnessOutcome(0, false, Outcome: "missing_pseudonym_key"))
            : IssueChallengeForCredentialAsync(owner.Origin, sessionRef, cancellationToken);
    }

    public Task<PasskeyWitnessOutcome> VerifyProofAsync(
        SentomaruWebSessionOwner owner,
        string rpId,
        IReadOnlyList<string> allowedOrigins,
        string authenticatorData,
        string clientDataJson,
        string signature,
        bool requireUserVerification = true,
        CancellationToken cancellationToken = default)
    {
        var sessionRef = sessionGuard.DeriveSessionRef(owner);
        return sessionRef is null
            ? Task.FromResult(new PasskeyWitnessOutcome(0, false, Outcome: "missing_pseudonym_key"))
            : VerifyProofForCredentialAsync(owner.Origin, sessionRef, rpId, allowedOrigins, authenticatorData, clientDataJson, signature, requireUserVerification, cancellationToken);
    }

    public Task<PasskeyWitnessOutcome> CheckReauthStepAsync(SentomaruWebSessionOwner owner, int maxAgeSeconds,
        CancellationToken cancellationToken = default)
    {
        var sessionRef = sessionGuard.DeriveSessionRef(owner);
        return sessionRef is null
            ? Task.FromResult(new PasskeyWitnessOutcome(0, false, Outcome: "missing_pseudonym_key"))
            : CheckReauthStepForCredentialAsync(owner.Origin, sessionRef, maxAgeSeconds, cancellationToken);
    }

    public async Task<PasskeyWitnessOutcome> RegisterCredentialAsync(
        string? origin,
        string credentialRef,
        string keyId,
        string publicKeyBase64,
        string? subjectRef = null,
        int? coseAlgorithm = null,
        long? signCount = null,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        if (string.IsNullOrWhiteSpace(credentialRef)) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_credential_ref");

        try
        {
            var result = await site.Client.RegisterWebSessionKeyAsync(new WebSessionKeyRequestDto
            {
                SessionRef = credentialRef,
                SubjectRef = subjectRef,
                KeyOrigin = "passkey",
                KeyId = keyId,
                PublicKey = publicKeyBase64,
                CoseAlgorithm = coseAlgorithm,
                SignCount = signCount,
            }, cancellationToken).ConfigureAwait(false);
            telemetry.OnPasskeyWitness(result.Succeeded ? "credential_registered" : "register_error", site.App);
            return new PasskeyWitnessOutcome(
                result.StatusCode,
                result.Succeeded,
                Outcome: result.Succeeded ? (result.Value?.Outcome ?? "registered") : result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnPasskeyWitness("register_error", site.App);
            logger.LogDebug("Sentomaru passkey credential registration failed ({Type}).", ex.GetType().Name);
            return new PasskeyWitnessOutcome(0, false, Outcome: "error");
        }
    }

    public Task<PasskeyWitnessOutcome> RemoveCredentialAsync(string? origin, string credentialRef, CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(origin);
        if (site is not { PasskeyEnabled: true }) return Task.FromResult(new PasskeyWitnessOutcome(0, false, Outcome: "disabled"));
        if (string.IsNullOrWhiteSpace(credentialRef)) return Task.FromResult(new PasskeyWitnessOutcome(0, false, Outcome: "missing_credential_ref"));
        return RemoveFromSiteAsync(site, credentialRef, cancellationToken);
    }

    public async Task<PasskeyWitnessOutcome> RemoveCredentialEverywhereAsync(string credentialRef, string? rpId = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(credentialRef)) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_credential_ref");
        var sites = router.ResolveAll().Where(s => s.PasskeyEnabled && (rpId is null || s.MatchesRpId(rpId))).ToList();
        if (sites.Count == 0) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");

        var results = new List<PasskeyWitnessOutcome>(sites.Count);
        foreach (var site in sites)
            results.Add(await RemoveFromSiteAsync(site, credentialRef, cancellationToken).ConfigureAwait(false));
        if (results.All(r => r.Succeeded)) return results[^1];
        var firstFailure = results.First(r => !r.Succeeded);
        return firstFailure with { Outcome = results.Any(r => r.Succeeded) ? "partial" : firstFailure.Outcome };
    }

    private async Task<PasskeyWitnessOutcome> RemoveFromSiteAsync(SentomaruResolvedSite site, string credentialRef, CancellationToken cancellationToken)
    {
        try
        {
            var result = await site.Client.DeleteWebSessionKeyAsync(credentialRef, cancellationToken).ConfigureAwait(false);
            telemetry.OnPasskeyWitness(result.Succeeded ? "credential_removed" : "remove_error", site.App);
            return new PasskeyWitnessOutcome(
                result.StatusCode,
                result.Succeeded,
                Outcome: result.Succeeded ? "removed" : result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnPasskeyWitness("remove_error", site.App);
            logger.LogDebug("Sentomaru passkey credential removal failed ({Type}).", ex.GetType().Name);
            return new PasskeyWitnessOutcome(0, false, Outcome: "error");
        }
    }

    public async Task<PasskeyWitnessOutcome> IssueChallengeForCredentialAsync(string? origin, string credentialRef, CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        if (string.IsNullOrWhiteSpace(credentialRef)) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_credential_ref");

        try
        {
            var result = await site.Client.IssueWebPasskeyChallengeAsync(credentialRef, cancellationToken).ConfigureAwait(false);
            telemetry.OnPasskeyWitness(result.Succeeded ? "challenge_issued" : "challenge_error", site.App);
            return new PasskeyWitnessOutcome(
                result.StatusCode,
                result.Succeeded,
                Challenge: result.Value?.Challenge,
                ExpiresInSeconds: result.Value?.ExpiresInSeconds ?? 0,
                Outcome: result.Succeeded ? "issued" : result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnPasskeyWitness("challenge_error", site.App);
            logger.LogDebug("Sentomaru passkey challenge failed ({Type}).", ex.GetType().Name);
            return new PasskeyWitnessOutcome(0, false, Outcome: "error");
        }
    }

    public async Task<PasskeyWitnessOutcome> VerifyProofForCredentialAsync(
        string? origin,
        string credentialRef,
        string rpId,
        IReadOnlyList<string> allowedOrigins,
        string authenticatorData,
        string clientDataJson,
        string signature,
        bool requireUserVerification = true,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        if (string.IsNullOrWhiteSpace(credentialRef)) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_credential_ref");

        try
        {
            var result = await site.Client.CheckWebPasskeyProofAsync(new WebPasskeyProofRequestDto
            {
                SessionRef = credentialRef,
                RpId = rpId,
                Origins = allowedOrigins,
                RequireUserVerification = requireUserVerification,
                AuthenticatorData = authenticatorData,
                ClientDataJson = clientDataJson,
                Signature = signature,
            }, cancellationToken).ConfigureAwait(false);
            var answer = result.Value;
            telemetry.OnPasskeyWitness(result.Succeeded ? (answer?.State ?? "verified") : "proof_error", site.App);
            return new PasskeyWitnessOutcome(
                result.StatusCode,
                result.Succeeded,
                Matched: answer?.Matched ?? false,
                UserVerified: answer?.UserVerified ?? false,
                State: answer?.State,
                Outcome: answer?.Outcome ?? result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnPasskeyWitness("proof_error", site.App);
            logger.LogDebug("Sentomaru passkey proof check failed ({Type}).", ex.GetType().Name);
            return new PasskeyWitnessOutcome(0, false, Outcome: "error");
        }
    }

    public async Task<PasskeyWitnessOutcome> CheckReauthStepForCredentialAsync(string? origin, string credentialRef, int maxAgeSeconds,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        if (string.IsNullOrWhiteSpace(credentialRef)) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_credential_ref");

        try
        {
            var result = await site.Client.CheckWebReauthStepAsync(credentialRef, maxAgeSeconds, cancellationToken).ConfigureAwait(false);
            var answer = result.Value;
            telemetry.OnPasskeyWitness(result.Succeeded ? (answer?.State ?? "checked") : "reauth_error", site.App);
            return new PasskeyWitnessOutcome(
                result.StatusCode,
                result.Succeeded,
                ReauthSatisfied: answer?.Satisfied ?? false,
                ReauthAgeSeconds: answer?.AgeSeconds,
                State: answer?.State,
                Outcome: result.Succeeded ? answer?.State : result.ErrorCode);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            telemetry.OnPasskeyWitness("reauth_error", site.App);
            logger.LogDebug("Sentomaru passkey reauth check failed ({Type}).", ex.GetType().Name);
            return new PasskeyWitnessOutcome(0, false, Outcome: "error");
        }
    }
}
