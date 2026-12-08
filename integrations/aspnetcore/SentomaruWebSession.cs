using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.25.0 (W-06 routes, contracts/web/web-session-routes-v1.md): body of <c>POST web/session-keys</c>. Only the PUBLIC half of the browser's session key
/// (SubjectPublicKeyInfo, base64) travels. <see cref="SessionRef"/> is the consumer's opaque pseudonym of the session (<c>[A-Za-z0-9._:-]{1,128}</c>) and
/// <see cref="SubjectRef"/> an optional pseudonym of the account: never an e-mail, a document number or a name.
/// </summary>
public sealed record WebSessionKeyRequestDto
{
    [JsonPropertyName("sessionRef")]
    public required string SessionRef { get; init; }

    /// <summary><c>webcrypto</c> (the key of <c>@ebees/sentomaru-web</c>) or <c>passkey</c>.</summary>
    [JsonPropertyName("keyOrigin")]
    public string KeyOrigin { get; init; } = "webcrypto";

    [JsonPropertyName("keyId")]
    public required string KeyId { get; init; }

    [JsonPropertyName("publicKey")]
    public required string PublicKey { get; init; }

    /// <summary>4.27.0: COSE algorithm for <c>keyOrigin = "passkey"</c> (-7 ES256 or -257 RS256); omitted for <c>webcrypto</c>.</summary>
    [JsonPropertyName("coseAlgorithm"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? CoseAlgorithm { get; init; }

    /// <summary>4.27.0: initial authenticator signature counter for <c>keyOrigin = "passkey"</c>; omitted for <c>webcrypto</c>.</summary>
    [JsonPropertyName("signCount"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? SignCount { get; init; }

    [JsonPropertyName("subjectRef"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SubjectRef { get; init; }
}

/// <summary>4.25.0: answer of <c>POST web/session-keys</c>: <c>registered</c> (201, new key) or <c>same</c> (200, the same key was already there).</summary>
public sealed record WebSessionKeyResponseDto
{
    [JsonPropertyName("outcome")]
    public string? Outcome { get; init; }
}

/// <summary>4.25.0: answer of <c>POST web/session-nonces</c>: a single-use value the page puts in its next signature.</summary>
public sealed record WebSessionNonceResponseDto
{
    [JsonPropertyName("nonce")]
    public string? Nonce { get; init; }

    [JsonPropertyName("expiresInSeconds")]
    public int ExpiresInSeconds { get; init; }
}

/// <summary>
/// 4.25.0: body of <c>POST web/session-proofs</c>. The backend forwards the values IT trusts (after its own proxy: method, authority, path, query) plus the
/// body bytes and the three signature headers the page sent. Build it with <see cref="SentomaruWebSession.ProofFrom"/>.
/// </summary>
public sealed record WebSessionProofRequestDto
{
    [JsonPropertyName("sessionRef")]
    public required string SessionRef { get; init; }

    [JsonPropertyName("method")]
    public required string Method { get; init; }

    [JsonPropertyName("authority")]
    public required string Authority { get; init; }

    [JsonPropertyName("path")]
    public required string Path { get; init; }

    /// <summary>Without the leading <c>?</c>; omitted when the URL has no query.</summary>
    [JsonPropertyName("query"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Query { get; init; }

    /// <summary>The signed body, base64 (at most 32 KiB decoded); omitted for an empty body.</summary>
    [JsonPropertyName("bodyBase64"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? BodyBase64 { get; init; }

    [JsonPropertyName("contentDigest"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ContentDigest { get; init; }

    [JsonPropertyName("signatureInput"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SignatureInput { get; init; }

    [JsonPropertyName("signature"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Signature { get; init; }
}

/// <summary>
/// 4.25.0: answer of <c>POST web/session-proofs</c>. ALWAYS advisory: <see cref="State"/> is <c>no-key-registered</c>, <c>no-proof-presented</c>,
/// <c>verified</c> or <c>refused</c>; <see cref="Outcome"/> (when headers were sent) is the W-05 result in kebab case (<c>matched</c>, <c>nonce-mismatch</c>…);
/// <see cref="Signals"/> are always the three session signals. Not a decision: declare the signals in the fraud or web evaluation.
/// </summary>
public sealed record WebSessionProofResponseDto
{
    [JsonPropertyName("advisory")]
    public bool Advisory { get; init; }

    [JsonPropertyName("state")]
    public string? State { get; init; }

    [JsonPropertyName("outcome")]
    public string? Outcome { get; init; }

    [JsonPropertyName("signals")]
    public IReadOnlyList<WebSignalDto> Signals { get; init; } = [];

    /// <summary>True only for <c>verified</c> with outcome <c>matched</c>.</summary>
    [JsonIgnore]
    public bool Matched => State == "verified" && Outcome == "matched";
}

/// <summary>4.27.0 (ExampleBackend#1791): answer of <c>POST web/passkey-challenges</c>: a single-use 32-byte WebAuthn challenge (base64url without padding).</summary>
public sealed record WebPasskeyChallengeResponseDto
{
    [JsonPropertyName("challenge")]
    public string? Challenge { get; init; }

    [JsonPropertyName("expiresInSeconds")]
    public int ExpiresInSeconds { get; init; }
}

/// <summary>
/// 4.27.0 (ExampleBackend#1791, contracts/web/web-passkey-proof-v1.md): body of <c>POST web/passkey-proofs</c>. The backend forwards the relying party id,
/// exact allowed origins (1 to 4) and the WebAuthn assertion bytes (base64 or base64url) returned by <c>navigator.credentials.get()</c>.
/// </summary>
public sealed record WebPasskeyProofRequestDto
{
    [JsonPropertyName("sessionRef")]
    public required string SessionRef { get; init; }

    [JsonPropertyName("rpId")]
    public required string RpId { get; init; }

    [JsonPropertyName("origins")]
    public required IReadOnlyList<string> Origins { get; init; }

    [JsonPropertyName("requireUserVerification")]
    public bool RequireUserVerification { get; init; }

    [JsonPropertyName("clientDataJson"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientDataJson { get; init; }

    [JsonPropertyName("authenticatorData"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AuthenticatorData { get; init; }

    [JsonPropertyName("signature"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Signature { get; init; }
}

/// <summary>4.27.0: answer of <c>POST web/passkey-proofs</c>. ALWAYS advisory; carries <see cref="UserVerified"/> from the authenticator UV flag.</summary>
public sealed record WebPasskeyProofResponseDto
{
    [JsonPropertyName("advisory")]
    public bool Advisory { get; init; }

    [JsonPropertyName("userVerified")]
    public bool UserVerified { get; init; }

    [JsonPropertyName("state")]
    public string? State { get; init; }

    [JsonPropertyName("outcome")]
    public string? Outcome { get; init; }

    [JsonPropertyName("signals")]
    public IReadOnlyList<WebSignalDto> Signals { get; init; } = [];

    /// <summary>True only for <c>verified</c> with outcome <c>matched</c>.</summary>
    [JsonIgnore]
    public bool Matched => State == "verified" && Outcome == "matched";
}

/// <summary>4.27.0 (W-12, contracts/web/web-reauth-step-v1.md): answer of <c>POST web/reauth-checks</c>. ALWAYS advisory (<c>satisfied</c> or <c>required</c>).</summary>
public sealed record WebReauthCheckResponseDto
{
    [JsonPropertyName("advisory")]
    public bool Advisory { get; init; }

    [JsonPropertyName("state")]
    public string? State { get; init; }

    [JsonPropertyName("ageSeconds")]
    public long? AgeSeconds { get; init; }

    [JsonIgnore]
    public bool Satisfied => State == "satisfied";
}

/// <summary>4.25.0: helpers to build the session-proof body from the request the backend received and to carry its signals into the fraud evaluation.</summary>
public static class SentomaruWebSession
{
    /// <summary>Largest body the route accepts to forward (32 KiB decoded).</summary>
    public const int MaxForwardedBodyBytes = 32_768;

    /// <summary>
    /// The proof body for <paramref name="request"/>, with the method, host, path and query the backend itself sees (put <c>UseForwardedHeaders</c> with your
    /// known proxies before this, so <c>Host</c> is the public one) and the body bytes it already read. Null when the body is larger than the route takes
    /// (the caller then treats the request as unproven, never as verified). Missing signature headers are left out: the server answers <c>no-proof-presented</c>.
    /// </summary>
    public static WebSessionProofRequestDto? ProofFrom(HttpRequest request, string sessionRef, ReadOnlySpan<byte> body)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrEmpty(sessionRef);
        if (body.Length > MaxForwardedBodyBytes) return null;
        var query = request.QueryString.HasValue ? request.QueryString.Value![1..] : null;
        static string? Header(HttpRequest r, string name) => r.Headers.TryGetValue(name, out var v) && v.Count == 1 && !string.IsNullOrEmpty(v[0]) ? v[0] : null;
        return new WebSessionProofRequestDto
        {
            SessionRef = sessionRef,
            Method = request.Method,
            Authority = request.Host.Value ?? "",
            Path = request.PathBase.Add(request.Path).Value is { Length: > 0 } path ? path : "/",
            Query = string.IsNullOrEmpty(query) ? null : query,
            BodyBase64 = body.IsEmpty ? null : Convert.ToBase64String(body),
            ContentDigest = Header(request, "Content-Digest"),
            SignatureInput = Header(request, "Signature-Input"),
            Signature = Header(request, "Signature"),
        };
    }

    /// <summary>
    /// Copies the three session signals of a proof answer into the fraud request's <c>webSignals</c>: <c>DETECTED</c> is true, <c>NOT_DETECTED</c> false and
    /// <c>UNKNOWN</c> (or a missing signal) is left out, never false. A null proof leaves the request unchanged.
    /// </summary>
    public static FraudEvaluationRequestDto WithSessionProof(this FraudEvaluationRequestDto request, WebSessionProofResponseDto? proof)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (proof is null) return request;
        bool? Read(string id) => proof.Signals.FirstOrDefault(s => s.SignalId == id)?.State switch
        {
            SentomaruWebSignalStates.Detected => true,
            SentomaruWebSignalStates.NotDetected => false,
            _ => null,
        };
        return request.WithWebSignals(
            sessionKeyMissing: Read(SentomaruWebSignals.SessionKeyMissing),
            sessionKeyNewForAccount: Read(SentomaruWebSignals.SessionKeyNewForAccount),
            cookieReplayNoProof: Read(SentomaruWebSignals.CookieReplayNoProof));
    }
}
