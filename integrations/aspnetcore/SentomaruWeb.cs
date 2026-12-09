using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.16.0 (WS-F, contracts/web/web-evaluation-v1.md): the closed catalog of web signal ids the route accepts. The server refuses an id outside it.
/// </summary>
public static class SentomaruWebSignals
{
    public const string SessionKeyMissing = "WEB_SESSION_KEY_MISSING";
    public const string SessionKeyNewForAccount = "WEB_SESSION_KEY_NEW_FOR_ACCOUNT";
    public const string CookieReplayNoProof = "WEB_COOKIE_REPLAY_NO_PROOF";
    public const string ClientHintMismatch = "WEB_CLIENT_HINT_MISMATCH";
    public const string ChallengeResult = "WEB_CHALLENGE_RESULT";

    /// <summary>The backend observed a spike of CSP violation reports (declared by it; client_observed, advisory, observe only).</summary>
    public const string CspViolationSpike = "WEB_CSP_VIOLATION_SPIKE";

    /// <summary>The backend's script inventory differs from its baseline (declared by it; client_observed, advisory, observe only).</summary>
    public const string ScriptInventoryDrift = "WEB_SCRIPT_INVENTORY_DRIFT";

    /// <summary>The page collector reported an automation hint (declared by the backend; never "human" when absent; advisory, observe only).</summary>
    public const string AutomationHint = "WEB_AUTOMATION_HINT";

    /// <summary>Plano 46 (W-B04): DBSC session binding downgrade observed by the backend (advisory, observe only).</summary>
    public const string DbscBindingDowngrade = "WEB_DBSC_BINDING_DOWNGRADE";

    /// <summary>Plano 46 (W-B04): DBSC session hijack risk observed by the backend (advisory, observe only).</summary>
    public const string DbscSessionHijack = "WEB_DBSC_SESSION_HIJACK";

    /// <summary>Plano 46 (W-B11): leaked credential k-anonymity hit observed by the backend (advisory, observe only).</summary>
    public const string LeakedCredentialHit = "WEB_LEAKED_CREDENTIAL_HIT";

    /// <summary>Plano 46 (W-B12): JA4 TLS fingerprint matched known automation profile (advisory, observe only).</summary>
    public const string Ja4Automation = "WEB_JA4_AUTOMATION";

    /// <summary>Plano 46 (W-B12): client IP originated from datacenter or Tor ASN (advisory, observe only).</summary>
    public const string AsnDatacenterOrTor = "WEB_ASN_DATACENTER_OR_TOR";

    /// <summary>Plano 46 (W-B12): CDP or WebDriver automation markers detected (advisory, observe only).</summary>
    public const string CdpAutomation = "WEB_CDP_AUTOMATION";

    /// <summary>Plano 46 (W-B07): DOM-Guard script/DOM integrity violation reported (advisory, observe only).</summary>
    public const string DomGuardViolation = "WEB_DOM_GUARD_VIOLATION";

    /// <summary>Plano 46 (W-B16): RFC 9421 Web Bot Auth signature verified against trusted directory (advisory, observe only).</summary>
    public const string BotAuthVerified = "WEB_BOT_AUTH_VERIFIED";

    /// <summary>The five ids of the observation and of the outcome table (fixed order of the cell states). The additional policy-channel signals have no Fraud weight and no cell in the table.</summary>
    public static IReadOnlyList<string> Closed { get; } =
        [SessionKeyMissing, SessionKeyNewForAccount, CookieReplayNoProof, ClientHintMismatch, ChallengeResult];

    /// <summary>Every id the evaluation route accepts: <see cref="Closed"/> plus the W-14 and Plano 46 observe-only signals.</summary>
    public static IReadOnlyList<string> Declarable { get; } =
        [.. Closed, CspViolationSpike, ScriptInventoryDrift, AutomationHint,
         DbscBindingDowngrade, DbscSessionHijack, LeakedCredentialHit, Ja4Automation,
         AsnDatacenterOrTor, CdpAutomation, DomGuardViolation, BotAuthVerified];
}

/// <summary>4.16.0: the three states a backend can declare for a web signal. A signal the body does not carry is read as UNKNOWN, never as clean.</summary>
public static class SentomaruWebSignalStates
{
    public const string Detected = "DETECTED";
    public const string NotDetected = "NOT_DETECTED";
    public const string Unknown = "UNKNOWN";
}

/// <summary>4.16.0: one declared web signal. A DECLARATION by the consumer's backend: it can be forged or suppressed, and Sentomaru never takes it as proof.</summary>
public sealed record WebSignalDto
{
    [JsonPropertyName("signalId")]
    public required string SignalId { get; init; }

    [JsonPropertyName("state")]
    public required string State { get; init; }
}

/// <summary>
/// 4.16.0: body of <c>POST /v1/{org}/{app}/{env}/web/evaluations</c>. The server reads it strictly (all or nothing): <see cref="Operation"/> matches
/// <c>[a-z0-9._-]{1,64}</c>, at most 16 signals, no other member, no free text. Nothing about the user, the session, the cookie, the IP or the
/// User-Agent can be carried, so none of it is sent.
/// </summary>
public sealed record WebEvaluationRequestDto
{
    [JsonPropertyName("operation")]
    public required string Operation { get; init; }

    [JsonPropertyName("signals")]
    public required IReadOnlyList<WebSignalDto> Signals { get; init; }

    /// <summary>
    /// 4.38.0 (Plano 46 / W-B16, #609): the RFC 9421 Web Bot Auth values of the agent's request, for the server to verify. Omitted when null.
    /// Accepted ONLY by a server whose Web Bot Auth switch is on, and never in a production scope (lab and HML): any other server refuses the
    /// whole body (400 web-evaluation-format). Set it with <see cref="SentomaruWeb.WithBotAuth"/>.
    /// </summary>
    [JsonPropertyName("botAuth")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WebBotAuthDto? BotAuth { get; init; }

    /// <summary>
    /// Plano 46 / W-B03 (#626, contracts/web/web-presence-v1.md section 6): the transactional WebAuthn assertion, for the server to verify. Omitted when null. Only the
    /// v2 contract carries it, so a request with it is sent with <c>Sentomaru-Web-Contract: 2</c> (and may get the enforced step-up answer). Set it with
    /// <see cref="SentomaruWebPresence.WithPresence"/>. A server with the presence flag off answers it as <c>unknown</c> / <c>presence-off</c>.
    /// </summary>
    [JsonPropertyName("presence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WebPresenceAssertionDto? Presence { get; init; }

    /// <summary>
    /// 4.42.0 (Plano 46 / W-B12, w191): the autonomous system the trusted edge found for the visitor (1 to 4294967295), for the server to match against
    /// its datacenter list (<c>asnDatacenter.serverMatched</c> in the answer: a match of a DECLARED number, never a verification). Omitted when null.
    /// Only the v2 contract carries it, and only a server with <c>SENTOMARU_WEB_ASN_MATCH</c> on, outside production, takes it; any other server refuses
    /// the whole body (400 web-evaluation-format). The client drops it from a v1 call. Set it through <see cref="SentomaruEdgeWebSignalOptions.SendAsn"/>.
    /// </summary>
    [JsonPropertyName("asn")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? Asn { get; init; }
}

/// <summary>
/// 4.42.0 (Plano 46 / W-B12, w191): the server's report when the request carried <c>asn</c>. <see cref="Declared"/> is what the request declared for
/// <c>WEB_ASN_DATACENTER_OR_TOR</c> (UNKNOWN when nothing); <see cref="ServerMatched"/> is DETECTED when the declared ASN is in the server's datacenter list.
/// Observe only: it changes no recommendation, and it is a list match, never proof of the visitor's network.
/// </summary>
public sealed record WebAsnDatacenterDto
{
    [JsonPropertyName("declared")]
    public string? Declared { get; init; }

    [JsonPropertyName("serverMatched")]
    public string? ServerMatched { get; init; }

    [JsonPropertyName("listVersion")]
    public int ListVersion { get; init; }
}

/// <summary>
/// 4.38.0 (Plano 46 / W-B16, #609): what the consumer forwards of an agent's signed request. <see cref="Authority"/> is the consumer's own host
/// (lower case, optional port); the three others are the agent's <c>Signature-Agent</c>, <c>Signature-Input</c> and <c>Signature</c> headers as
/// received. A verified agent comes back as <c>WEB_BOT_AUTH_VERIFIED</c> DETECTED: an agent, never a human, observe only.
/// </summary>
public sealed record WebBotAuthDto
{
    [JsonPropertyName("authority")]
    public required string Authority { get; init; }

    [JsonPropertyName("signatureAgent")]
    public required string SignatureAgent { get; init; }

    [JsonPropertyName("signatureInput")]
    public required string SignatureInput { get; init; }

    [JsonPropertyName("signature")]
    public required string Signature { get; init; }
}

/// <summary>
/// 4.16.0: the advisory answer of the scope's active <c>channel: web</c> policy. <see cref="Advisory"/> is always true and <see cref="Mode"/> always
/// "shadow". <see cref="Recommendation"/> is never "challenge" nor "deny": read <see cref="EvaluatedAction"/> for what the rules would say, and decide
/// yourself. A scope with no web policy answers <c>policyId</c> null, "defer" and the reason code WEB_POLICY_NONE.
/// </summary>
public sealed record WebEvaluationResponseDto
{
    [JsonPropertyName("advisory")]
    public bool Advisory { get; init; }

    [JsonPropertyName("policyId")]
    public string? PolicyId { get; init; }

    [JsonPropertyName("policyVersion")]
    public string? PolicyVersion { get; init; }

    [JsonPropertyName("policyDigest")]
    public string? PolicyDigest { get; init; }

    [JsonPropertyName("mode")]
    public string? Mode { get; init; }

    [JsonPropertyName("recommendation")]
    public string? Recommendation { get; init; }

    [JsonPropertyName("evaluatedAction")]
    public string? EvaluatedAction { get; init; }

    [JsonPropertyName("rulesMatched")]
    public IReadOnlyList<string> RulesMatched { get; init; } = [];

    [JsonPropertyName("reasonCodes")]
    public IReadOnlyList<string> ReasonCodes { get; init; } = [];

    [JsonPropertyName("observedRules")]
    public IReadOnlyList<string> ObservedRules { get; init; } = [];

    /// <summary>Web enforce (contracts/web/web-evaluation-v2.md, not published): "step_up" on an enforced answer; null otherwise.</summary>
    [JsonPropertyName("challengeKind")]
    public string? ChallengeKind { get; init; }

    /// <summary>
    /// True only for the answer a v2 call can get when the scope enforces: <see cref="Advisory"/> false, <see cref="Mode"/> "enforce", <see cref="Recommendation"/> "challenge" with
    /// <see cref="ChallengeKind"/> "step_up". It is a recommendation the consumer may act on with a step it already has (never a refusal): act only when the call asked for v2
    /// and fail open on every other outcome.
    /// </summary>
    [JsonIgnore]
    public bool IsEnforced => !Advisory && Mode == "enforce" && Recommendation == "challenge" && ChallengeKind == "step_up";

    /// <summary>#626: the server's reading of the <c>presence</c> the request carried (state, outcome, UV flag, receipt); null when none was sent nor needed.</summary>
    [JsonPropertyName("presence")]
    public WebPresenceResultDto? Presence { get; init; }

    /// <summary>4.42.0 (w191): the server's ASN list match; null when the request carried no <c>asn</c>.</summary>
    [JsonPropertyName("asnDatacenter")]
    public WebAsnDatacenterDto? AsnDatacenter { get; init; }
}

/// <summary>
/// Web enforce (contracts/web/web-evaluation-v2.md, decision of 30/11/2026, not published): the opt-in of one web evaluation call. <see cref="AcceptEnforce"/> sends
/// <c>Sentomaru-Web-Contract: 2</c>; the answer may then be an enforced challenge (<see cref="WebEvaluationResponseDto.IsEnforced"/>). Without it the call is the v1 one.
/// </summary>
public sealed record WebEvaluationOptions
{
    public bool AcceptEnforce { get; init; }
}

/// <summary>4.16.0: builds the request in the form the server accepts, so a consumer cannot send a body the route refuses for format.</summary>
public static partial class SentomaruWeb
{
    private const int MaxSignals = 16;

    [GeneratedRegex("\\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?\\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex AuthorityFormat();

    /// <summary>
    /// 4.38.0 (Plano 46 / W-B16, #609): the request with the agent's Web Bot Auth values read from <paramref name="agentRequest"/> (its <c>Host</c>
    /// and exactly one each of <c>Signature-Agent</c>, <c>Signature-Input</c> and <c>Signature</c>, in the shape and size the server accepts). Any
    /// header absent, repeated or outside that shape: the request comes back unchanged (no botAuth), so a body the server would refuse is never built.
    /// OPT-IN: call it only for a scope whose server has the Web Bot Auth switch on (lab or HML); a server without it, and every production scope,
    /// refuses a body with botAuth (400 web-evaluation-format) and the evaluation is lost.
    /// </summary>
    public static WebEvaluationRequestDto WithBotAuth(this WebEvaluationRequestDto request, HttpRequest agentRequest)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(agentRequest);
        var authority = agentRequest.Host.HasValue ? agentRequest.Host.Value.ToLowerInvariant() : null;
        if (authority is not { Length: > 0 and <= 260 } || !AuthorityFormat().IsMatch(authority)) return request;
        if (Header(agentRequest, "Signature-Agent", 256) is not { } agent || Header(agentRequest, "Signature-Input", 512) is not { } input
            || Header(agentRequest, "Signature", 600) is not { } signature) return request;
        return request with { BotAuth = new WebBotAuthDto { Authority = authority, SignatureAgent = agent, SignatureInput = input, Signature = signature } };
    }

    private static string? Header(HttpRequest request, string name, int max) =>
        request.Headers.TryGetValue(name, out var values) && values.Count == 1 && values[0] is { Length: > 0 } v && v.Length <= max
            && v.All(c => c is >= ' ' and <= '~') && v.Any(c => c != ' ') ? v : null;

    /// <summary>
    /// Builds a request from <paramref name="operation"/> and the signals the backend observed. Returns null when the operation is not
    /// <c>[a-z0-9._-]{1,64}</c>, a signal id is outside the closed catalog, a state is not one of the three, or a signal repeats: the server would answer
    /// 400 web-evaluation-format for the whole body, so nothing is sent. A signal not listed is read by the server as UNKNOWN (never as clean).
    /// </summary>
    public static WebEvaluationRequestDto? TryBuild(string operation, IEnumerable<(string SignalId, string State)> signals)
    {
        ArgumentNullException.ThrowIfNull(signals);
        if (!ValidOperation(operation)) return null;
        var list = new List<WebSignalDto>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (id, state) in signals)
        {
            if (list.Count == MaxSignals) return null;
            if (!SentomaruWebSignals.Declarable.Contains(id) || !ValidState(state) || !seen.Add(id)) return null;
            list.Add(new WebSignalDto { SignalId = id, State = state });
        }
        return new WebEvaluationRequestDto { Operation = operation, Signals = list };
    }

    private static bool ValidState(string? state) =>
        state is SentomaruWebSignalStates.Detected or SentomaruWebSignalStates.NotDetected or SentomaruWebSignalStates.Unknown;

    private static bool ValidOperation(string? operation)
    {
        if (string.IsNullOrEmpty(operation) || operation.Length > 64) return false;
        foreach (var c in operation)
            if (!(c is >= 'a' and <= 'z' || c is >= '0' and <= '9' || c is '.' or '_' or '-')) return false;
        return true;
    }
}
