using System.Security.Cryptography;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Sentomaru.AspNetCore;

// Plano 46 / W-B03 (#626, contracts/web/web-presence-v1.md sections 5 and 6, docs/web/webauthn-presenca-desenho.md section 7): the consumer side of the
// transactional web presence. The adapter only forwards: it builds the bodies in the format the routes accept, and checks the answers against the contract.
// Nothing is verified here (no WebAuthn check, no receipt check): the Sentomaru server verifies. The server routes are behind a flag that is OFF
// (404 web-presence-off).

/// <summary><c>POST web/presence-credentials/challenges</c>: the 32-byte registration challenge (base64url) for <c>navigator.credentials.create</c>, single use, 5 min.</summary>
public sealed record WebPresenceRegistrationChallengeDto
{
    [JsonPropertyName("challenge")]
    public required string Challenge { get; init; }

    [JsonPropertyName("expiresInSeconds")]
    public int ExpiresInSeconds { get; init; }
}

/// <summary>
/// <c>POST web/presence-credentials</c>: the creation ceremony the page ran (<c>createPresenceCredential</c> of <c>@ebees/sentomaru-web/presence</c>) plus
/// <see cref="SubjectRef"/> and the backend's OWN <see cref="Origins"/> (1 to 4 <c>https://host[:port]</c>; never taken from the page).
/// </summary>
public sealed record WebPresenceRegistrationRequestDto
{
    [JsonPropertyName("subjectRef")]
    public required string SubjectRef { get; init; }

    [JsonPropertyName("rpId")]
    public required string RpId { get; init; }

    [JsonPropertyName("origins")]
    public required IReadOnlyList<string> Origins { get; init; }

    [JsonPropertyName("clientDataJson")]
    public required string ClientDataJson { get; init; }

    [JsonPropertyName("attestationObject")]
    public required string AttestationObject { get; init; }

    [JsonPropertyName("credentialId")]
    public required string CredentialId { get; init; }
}

/// <summary>"registered" (201) or "same" (200). A refused ceremony is a failure 422 <c>web-presence-registration-refused</c> whose reason is the server's slug.</summary>
public sealed record WebPresenceRegistrationResponseDto
{
    [JsonPropertyName("outcome")]
    public required string Outcome { get; init; }
}

/// <summary><c>POST web/presence-credentials/status</c>: how many active credentials the account has and when one was last used; never a key or an id.</summary>
public sealed record WebPresenceCredentialStatusDto
{
    [JsonPropertyName("registered")]
    public int Registered { get; init; }

    [JsonPropertyName("lastUsedAt")]
    public DateTimeOffset? LastUsedAt { get; init; }
}

/// <summary><c>POST web/presence-challenges</c>: the transactional challenge (32 bytes) and its nonce (16 bytes), base64url, single use, 5 min.</summary>
public sealed record WebPresenceChallengeDto
{
    [JsonPropertyName("challenge")]
    public required string Challenge { get; init; }

    [JsonPropertyName("nonce")]
    public required string Nonce { get; init; }

    [JsonPropertyName("expiresInSeconds")]
    public int ExpiresInSeconds { get; init; }
}

/// <summary>
/// The <c>presence</c> member of the v2 web evaluation: the assertion the page made (<c>getPresenceAssertion</c>) plus the backend's own <see cref="Origins"/>.
/// Build it with <see cref="SentomaruWebPresence.TryBuildAssertion"/>, which gives null for a member the server would refuse.
/// </summary>
public sealed record WebPresenceAssertionDto
{
    [JsonPropertyName("subjectRef")]
    public required string SubjectRef { get; init; }

    [JsonPropertyName("operationId")]
    public required string OperationId { get; init; }

    [JsonPropertyName("payloadDigest")]
    public required string PayloadDigest { get; init; }

    [JsonPropertyName("nonce")]
    public required string Nonce { get; init; }

    [JsonPropertyName("credentialId")]
    public required string CredentialId { get; init; }

    [JsonPropertyName("origins")]
    public required IReadOnlyList<string> Origins { get; init; }

    [JsonPropertyName("clientDataJson")]
    public required string ClientDataJson { get; init; }

    [JsonPropertyName("authenticatorData")]
    public required string AuthenticatorData { get; init; }

    [JsonPropertyName("signature")]
    public required string Signature { get; init; }
}

/// <summary>
/// The <c>presence</c> member of the evaluation answer: <see cref="State"/> (verified, missing, refused, unknown), the outcome slug, the UV flag, and the receipt
/// when the server verified the assertion with the class the policy asks and its Trust receipt signer is configured.
/// </summary>
public sealed record WebPresenceResultDto
{
    [JsonPropertyName("state")]
    public required string State { get; init; }

    [JsonPropertyName("outcome")]
    public string? Outcome { get; init; }

    [JsonPropertyName("userVerified")]
    public bool UserVerified { get; init; }

    [JsonPropertyName("receipt")]
    public WebPresenceReceiptDto? Receipt { get; init; }
}

/// <summary>
/// The web presence receipt (schema <c>sentomaru-web-presence-receipt/2</c>), signed by the Sentomaru Trust receipt key <see cref="KeyId"/> (ECDSA P-256, IEEE P1363,
/// base64url), whose public key is at <c>/.well-known/sentomaru-trust-keys/keys/{keyId}.pub</c>. Keep it as it came: the signed message is described in
/// contracts/web/web-presence-v1.md section 6.1. Verify it offline with <see cref="SentomaruWebPresence.VerifyReceipt(WebPresenceReceiptDto, string)"/> (#636).
/// </summary>
public sealed record WebPresenceReceiptDto
{
    [JsonPropertyName("schema")] public required string Schema { get; init; }
    [JsonPropertyName("scope")] public required string Scope { get; init; }
    [JsonPropertyName("subjectRef")] public required string SubjectRef { get; init; }
    [JsonPropertyName("operation")] public required string Operation { get; init; }
    [JsonPropertyName("operationId")] public required string OperationId { get; init; }
    [JsonPropertyName("payloadDigest")] public required string PayloadDigest { get; init; }
    [JsonPropertyName("nonce")] public required string Nonce { get; init; }
    [JsonPropertyName("credentialIdSha256")] public required string CredentialIdSha256 { get; init; }
    [JsonPropertyName("userVerified")] public bool UserVerified { get; init; }
    [JsonPropertyName("rpId")] public required string RpId { get; init; }
    [JsonPropertyName("verifiedAt")] public long VerifiedAt { get; init; }
    [JsonPropertyName("keyId")] public required string KeyId { get; init; }
    [JsonPropertyName("signature")] public required string Signature { get; init; }
}

/// <summary>Builders of the presence bodies in the format the routes accept; null where the server would refuse the body, so nothing is sent.</summary>
public static partial class SentomaruWebPresence
{
    public const string ReceiptSchema = "sentomaru-web-presence-receipt/2";

    [GeneratedRegex("\\A[A-Za-z0-9._:-]{1,128}\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex RefFormat();

    [GeneratedRegex("\\A[a-z0-9._-]{1,64}\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex OperationFormat();

    // The route's own origin shape (WebPresenceRouteInput): https://host[:port], distinct, 1 to 4.
    [GeneratedRegex("\\Ahttps://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex OriginFormat();

    [GeneratedRegex("\\A[A-Za-z0-9_-]+\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex Base64UrlFormat();

    /// <summary>SHA-256 of the exact bytes the backend executes, base64url without padding: the <c>payloadDigest</c> of the challenge and of the assertion.</summary>
    public static string PayloadDigest(ReadOnlySpan<byte> payload) => ToBase64Url(SHA256.HashData(payload));

    public static bool IsValidRef(string? value) => value is not null && RefFormat().IsMatch(value);

    public static bool IsValidOperation(string? value) => value is not null && OperationFormat().IsMatch(value);

    /// <summary>The <c>presence</c> member, or null when a member is out of the format the evaluation route accepts (it would refuse the whole body).</summary>
    public static WebPresenceAssertionDto? TryBuildAssertion(string subjectRef, string operationId, string payloadDigest, string nonce, string credentialId,
        IReadOnlyList<string> origins, string clientDataJson, string authenticatorData, string signature)
    {
        if (!Canonical(payloadDigest, 32) || !Canonical(nonce, 16) || !ValidOrigins(origins) || !B64(credentialId, Chars(1023)) || !B64(clientDataJson, Chars(4096))
            || !B64(authenticatorData, Chars(1024)) || !B64(signature, Chars(1024)))
            return null;
        // subjectRef and operationId out of format are not a body format error at the server (they come back as refused / presence-format); still, nothing
        // useful can come of them, so they are refused here too.
        if (!IsValidRef(subjectRef) || !IsValidRef(operationId)) return null;
        return new WebPresenceAssertionDto
        {
            SubjectRef = subjectRef, OperationId = operationId, PayloadDigest = payloadDigest, Nonce = nonce, CredentialId = credentialId, Origins = origins.ToArray(),
            ClientDataJson = clientDataJson, AuthenticatorData = authenticatorData, Signature = signature,
        };
    }

    /// <summary>The evaluation request with <paramref name="presence"/>; the call then goes as contract v2 (<c>Sentomaru-Web-Contract: 2</c>), the only one that carries it.</summary>
    public static WebEvaluationRequestDto WithPresence(this WebEvaluationRequestDto request, WebPresenceAssertionDto presence)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(presence);
        return request with { Presence = presence };
    }

    internal static bool ValidOrigins(IReadOnlyList<string>? origins) =>
        origins is { Count: >= 1 and <= 4 } && origins.All(o => o is not null && OriginFormat().IsMatch(o)) && origins.Distinct(StringComparer.Ordinal).Count() == origins.Count;

    internal static bool ValidRegistration(WebPresenceRegistrationRequestDto r) =>
        IsValidRef(r.SubjectRef) && r.RpId is { Length: > 0 and <= 253 } && ValidOrigins(r.Origins) && B64(r.ClientDataJson, Chars(4096)) && B64(r.AttestationObject, Chars(8192))
        && B64(r.CredentialId, Chars(1023));

    internal static bool Canonical(string? text, int length)
    {
        if (text is null || text.Length != (length * 4 + 2) / 3 || !Base64UrlFormat().IsMatch(text)) return false;
        try
        {
            var p = text.Replace('-', '+').Replace('_', '/');
            var bytes = Convert.FromBase64String(p.PadRight(p.Length + (4 - p.Length % 4) % 4, '='));
            return bytes.Length == length && ToBase64Url(bytes) == text;
        }
        catch (FormatException) { return false; }
    }

    // The route caps decoded bytes (client data 4096, attestation object 8192, credential id 1023, authenticator data and signature 1024).
    private static int Chars(int bytes) => (bytes * 4 + 2) / 3;

    private static bool B64(string? text, int maxChars) => text is { Length: > 0 } && text.Length <= maxChars && Base64UrlFormat().IsMatch(text) && text.Length % 4 != 1;

    private static string ToBase64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
