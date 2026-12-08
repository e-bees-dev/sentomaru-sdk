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
/// 4.29.0 (#587): multi-site, fail-open WebAuthn passkey witness wrapping <c>web/passkey-challenges</c>,
/// <c>web/passkey-proofs</c> and <c>web/reauth-checks</c> with HMAC-pseudonymized session references.
/// </summary>
public interface ISentomaruPasskeyWitness
{
    Task<PasskeyWitnessOutcome> IssueChallengeAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default);

    Task<PasskeyWitnessOutcome> VerifyProofAsync(SentomaruWebSessionOwner owner, string rpId, IReadOnlyList<string> allowedOrigins,
        string authenticatorData, string clientDataJson, string signature, bool requireUserVerification = true,
        CancellationToken cancellationToken = default);

    Task<PasskeyWitnessOutcome> CheckReauthStepAsync(SentomaruWebSessionOwner owner, int maxAgeSeconds,
        CancellationToken cancellationToken = default);
}

internal sealed class SentomaruPasskeyWitness(
    ISentomaruSiteRouter router,
    ISentomaruWebSessionGuard sessionGuard,
    ISentomaruTelemetrySink telemetry,
    ILogger<SentomaruPasskeyWitness> logger) : ISentomaruPasskeyWitness
{
    public async Task<PasskeyWitnessOutcome> IssueChallengeAsync(SentomaruWebSessionOwner owner, CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        var sessionRef = sessionGuard.DeriveSessionRef(owner);
        if (sessionRef is null) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_pseudonym_key");

        try
        {
            var result = await site.Client.IssueWebPasskeyChallengeAsync(sessionRef, cancellationToken).ConfigureAwait(false);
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

    public async Task<PasskeyWitnessOutcome> VerifyProofAsync(
        SentomaruWebSessionOwner owner,
        string rpId,
        IReadOnlyList<string> allowedOrigins,
        string authenticatorData,
        string clientDataJson,
        string signature,
        bool requireUserVerification = true,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        var sessionRef = sessionGuard.DeriveSessionRef(owner);
        if (sessionRef is null) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_pseudonym_key");

        try
        {
            var result = await site.Client.CheckWebPasskeyProofAsync(new WebPasskeyProofRequestDto
            {
                SessionRef = sessionRef,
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

    public async Task<PasskeyWitnessOutcome> CheckReauthStepAsync(SentomaruWebSessionOwner owner, int maxAgeSeconds,
        CancellationToken cancellationToken = default)
    {
        var site = router.ResolveByOrigin(owner.Origin);
        if (site is not { PasskeyEnabled: true }) return new PasskeyWitnessOutcome(0, false, Outcome: "disabled");
        var sessionRef = sessionGuard.DeriveSessionRef(owner);
        if (sessionRef is null) return new PasskeyWitnessOutcome(0, false, Outcome: "missing_pseudonym_key");

        try
        {
            var result = await site.Client.CheckWebReauthStepAsync(sessionRef, maxAgeSeconds, cancellationToken).ConfigureAwait(false);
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
