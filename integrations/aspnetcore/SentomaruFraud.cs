using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.12.0 (Fraud F-10): <c>deviceSignals</c> of <c>POST /v1/{org}/{app}/{env}/fraud/evaluate</c>. Only the member the
/// reattestation measurement needs; the server refuses members it does not know, so nothing else is sent from here.
/// </summary>
public sealed record FraudDeviceSignalsDto
{
    /// <summary>
    /// The <c>installationId</c> Sentomaru returned for the verified installation, a canonical 36-character UUID. A
    /// DECLARATION by the consumer: Sentomaru uses it only to read the server's own attestation history (rule
    /// <c>DEVICE_BOOT_STATE_CHANGED</c>), never stores the link, and ignores an id that does not match the scope. Take it
    /// from a Sentomaru evaluation your own pipeline verified (<see cref="SentomaruFraud.WithInstallation"/>), never from
    /// a value the app or the user typed.
    /// </summary>
    [JsonPropertyName("installationId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? InstallationId { get; init; }
}

/// <summary>
/// 4.12.0 (Fraud F-10): <c>sessionSignals</c>, the member that dates a credential change (0 to 2592000 seconds). 4.24.0 adds the rest of the declared set the
/// server already reads (<c>contracts/fraud/api-v1.md</c>, session rules): every member is optional and omitted while null (never sent as <c>false</c> or <c>0</c>),
/// with the server's own JSON names. All are DECLARATIONS of the consumer's backend; nothing is verified by the server. Use <see cref="SentomaruFraud.WithSessionSignals"/>
/// to set them: it drops a value the server could not read, instead of sending it.
/// </summary>
public sealed record FraudSessionSignalsDto
{
    [JsonPropertyName("credentialChangedSecondsAgo"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? CredentialChangedSecondsAgo { get; init; }

    /// <summary>The client address the consumer saw. Read only by the optional risk-geo module, which derives country, region and ASN into the counters of <c>GET …/admin/risk-geo</c> after the evaluation is stored: it never changes the score, the decision or the reason codes, and is not stored with the evaluation.</summary>
    [JsonPropertyName("ipAddress"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? IpAddress { get; init; }

    /// <summary>Declared flag; scores <c>SESSION_DATACENTER_OR_TOR</c>. The server does not look the address up.</summary>
    [JsonPropertyName("isDatacenterOrTor"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? IsDatacenterOrTor { get; init; }

    /// <summary>Declared flag; scores <c>SESSION_VPN_OR_PROXY</c>.</summary>
    [JsonPropertyName("isVpnOrProxy"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? IsVpnOrProxy { get; init; }

    /// <summary>Accepted by the server and scored by no rule.</summary>
    [JsonPropertyName("countryCode"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CountryCode { get; init; }

    /// <summary>The User-Agent the consumer saw. Only its presence matters: with <see cref="UserAgentMismatch"/> true the evidence says "ua-declared" instead of "Mismatch". The text is not parsed, stored or echoed.</summary>
    [JsonPropertyName("clientUserAgent"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientUserAgent { get; init; }

    /// <summary>Declared flag; scores <c>SESSION_UA_MISMATCH</c>.</summary>
    [JsonPropertyName("userAgentMismatch"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? UserAgentMismatch { get; init; }

    /// <summary>With <see cref="TimeDifferenceMinutes"/> (greater than 0) scores <c>SESSION_IMPOSSIBLE_TRAVEL</c> above the model's feasible speed.</summary>
    [JsonPropertyName("geoDistanceKm"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public double? GeoDistanceKm { get; init; }

    [JsonPropertyName("timeDifferenceMinutes"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public double? TimeDifferenceMinutes { get; init; }

    /// <summary>Scores <c>SESSION_MULTI_ACCOUNT_SPREE</c> above the model's threshold.</summary>
    [JsonPropertyName("recentAccountsOnDevice"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RecentAccountsOnDevice { get; init; }

    /// <summary>Declared by the app (mobile); scores <c>SESSION_CALL_ACTIVE</c>.</summary>
    [JsonPropertyName("callActive"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? CallActive { get; init; }

    /// <summary>Declared by the app (mobile); scores <c>SESSION_SCREEN_SHARED</c>.</summary>
    [JsonPropertyName("screenShared"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ScreenShared { get; init; }
}

/// <summary>
/// 4.14.0 (Fraud F-03c, migration 0122): <c>context</c> of the evaluation request, the closed-format labels the calibration report segments by.
/// DECLARED by the consumer, never scored, never a decision input. A member that does not match the server's format is not sent (the server
/// answers 400 for the whole evaluation otherwise): <see cref="SentomaruFraud.WithContext"/> drops it. Needs a Sentomaru with migration 0122; an older
/// one refuses the member it does not know.
/// </summary>
public sealed record FraudSegmentContextDto
{
    [JsonPropertyName("platform"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Platform { get; init; }

    [JsonPropertyName("sdkVersion"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SdkVersion { get; init; }

    [JsonPropertyName("attestationLevel"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AttestationLevel { get; init; }

    [JsonPropertyName("operation"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Operation { get; init; }
}

/// <summary>
/// 4.23.0 (Fraud WS-W W-10/W-11): <c>webSignals</c> of the fraud evaluation, five optional members the consumer's backend declares about a web session
/// (a browser cannot say them). Observe-only: the server gives them weight zero, so they show in the breakdown and never move the score or the decision.
/// An absent member is omitted from the body, never sent as <c>false</c>: "not observed" must not read as "checked and clean"
/// (<c>contracts/web/web-evaluation-consumer-examplebackend-v1.md</c>, rule 1). Needs a Sentomaru that knows <c>webSignals</c> (W-10); an older one refuses the member.
/// </summary>
public sealed record FraudWebSignalsDto
{
    [JsonPropertyName("sessionKeyMissing"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? SessionKeyMissing { get; init; }

    [JsonPropertyName("sessionKeyNewForAccount"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? SessionKeyNewForAccount { get; init; }

    [JsonPropertyName("cookieReplayNoProof"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? CookieReplayNoProof { get; init; }

    [JsonPropertyName("clientHintMismatch"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ClientHintMismatch { get; init; }

    /// <summary>The result of the bot challenge the consumer already runs (one of <see cref="SentomaruFraudChallengeResults"/>). Only <c>failed</c> adds a contributor; a pass is never a credit.</summary>
    [JsonPropertyName("challengeResult"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ChallengeResult { get; init; }

    /// <summary>4.35.0 (Plano 46 / W-B11, #608): a k-anonymous leaked-credential check found the credential. Omitted when the check did not complete (fail-open).</summary>
    [JsonPropertyName("leakedCredentialHit"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? LeakedCredentialHit { get; init; }

    /// <summary>4.35.0 (Plano 46 / W-B12, #608): the consumer matched the TLS JA4 fingerprint to an automation client.</summary>
    [JsonPropertyName("ja4Automation"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Ja4Automation { get; init; }

    /// <summary>4.35.0 (Plano 46 / W-B12, #608): the JA4 text (36 characters), matched by the server against its curated table and never stored there.</summary>
    [JsonPropertyName("ja4Fingerprint"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Ja4Fingerprint { get; init; }

    /// <summary>4.35.0 (Plano 46 / W-B12, #608): the source network is a datacenter or a Tor exit.</summary>
    [JsonPropertyName("asnDatacenterOrTor"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? AsnDatacenterOrTor { get; init; }

    /// <summary>4.35.0 (Plano 46 / W-B12, #608): CDP or WebDriver markers were observed in the session.</summary>
    [JsonPropertyName("cdpAutomation"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? CdpAutomation { get; init; }

    /// <summary>4.36.0 (fraud contract v1.3, Plano 46 / W-B04): from the DBSC refresh answer (<see cref="SentomaruWebSession.WithDbscRefresh"/>). Needs a server with contract v1.3.</summary>
    [JsonPropertyName("dbscBindingDowngrade"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? DbscBindingDowngrade { get; init; }

    /// <summary>4.36.0 (fraud contract v1.3): see <see cref="DbscBindingDowngrade"/>.</summary>
    [JsonPropertyName("dbscSessionHijack"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? DbscSessionHijack { get; init; }
}

/// <summary>4.23.0: the values of <see cref="FraudWebSignalsDto.ChallengeResult"/> the adapter sends.</summary>
public static class SentomaruFraudChallengeResults
{
    public const string Passed = "passed";
    public const string Failed = "failed";
    public const string NotPresented = "not-presented";
    public const string Unavailable = "unavailable";
    internal static readonly string[] All = [Passed, Failed, NotPresented, Unavailable];
}

/// <summary>Optional transaction facts declared by the consumer. Use a scope-local opaque identifier for RecipientKey.</summary>
public sealed record FraudTransactionSignalsDto
{
    [JsonPropertyName("amount"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public decimal? Amount { get; init; }

    [JsonPropertyName("currency"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Currency { get; init; }

    [JsonPropertyName("recipientKey"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecipientKey { get; init; }

    [JsonPropertyName("isNewRecipient"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? IsNewRecipient { get; init; }
}

/// <summary>Optional device-side behavior aggregates for the PIX combinations. Do not send raw input events.</summary>
public sealed record FraudBehaviorSignalsDto
{
    [JsonPropertyName("injectedInputDetected"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? InjectedInputDetected { get; init; }

    [JsonPropertyName("accessibilityAutomationActive"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? AccessibilityAutomationActive { get; init; }
}

/// <summary>Optional Fraud v1.1 threat states. Use only the closed codes from the server contract.</summary>
public sealed record FraudThreatSignalsDto
{
    [JsonPropertyName("a11yRisk"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? A11yRisk { get; init; }

    [JsonPropertyName("a11yNonTool"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? A11yNonTool { get; init; }

    [JsonPropertyName("overlay"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Overlay { get; init; }

    [JsonPropertyName("screenCapture"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ScreenCapture { get; init; }

    [JsonPropertyName("knownMalware"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? KnownMalware { get; init; }

    [JsonPropertyName("appAccessRisk"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? AppAccessRisk { get; init; }

    [JsonPropertyName("playProtectVerdict"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PlayProtectVerdict { get; init; }

    [JsonPropertyName("humanTouchAbsent"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? HumanTouchAbsent { get; init; }
}

/// <summary>
/// 4.12.0 (Fraud F-10): the subset of the fraud evaluation request an integrating backend sends to give Sentomaru the
/// installation behind a transaction. <see cref="DeviceId"/> is the consumer's own device handle (1 to 128 characters).
/// Not a full model of the fraud request: other signals stay out until a consumer needs them.
/// </summary>
public sealed record FraudEvaluationRequestDto
{
    [JsonPropertyName("deviceId")]
    public required string DeviceId { get; init; }

    [JsonPropertyName("subjectId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SubjectId { get; init; }

    /// <summary>4.31.0 (ExampleBackend#1814): optional display-only subject label (1..256 chars, e.g. normalized e-mail) shown in the Console Fraud table/search without altering <see cref="SubjectId"/> correlation.</summary>
    [JsonPropertyName("subjectLabel"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SubjectLabel { get; init; }

    [JsonPropertyName("transactionId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TransactionId { get; init; }

    [JsonPropertyName("deviceSignals"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudDeviceSignalsDto? DeviceSignals { get; init; }

    [JsonPropertyName("sessionSignals"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudSessionSignalsDto? SessionSignals { get; init; }

    [JsonPropertyName("transactionSignals"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudTransactionSignalsDto? TransactionSignals { get; init; }

    [JsonPropertyName("behaviorSignals"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudBehaviorSignalsDto? BehaviorSignals { get; init; }

    [JsonPropertyName("threatSignals"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudThreatSignalsDto? ThreatSignals { get; init; }

    /// <summary>4.14.0: omitted from the body while null, so a consumer that never sets it sends what 4.13.0 sent.</summary>
    [JsonPropertyName("context"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudSegmentContextDto? Context { get; init; }

    /// <summary>4.23.0: omitted from the body while null (see <see cref="FraudWebSignalsDto"/>).</summary>
    [JsonPropertyName("webSignals"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public FraudWebSignalsDto? WebSignals { get; init; }
}

/// <summary>4.12.0 (Fraud F-10): the evaluation as Sentomaru recorded it. <see cref="Decision"/> is Allow, Monitor, StepUp or Block; advisory.</summary>
public sealed record FraudEvaluationResponseDto
{
    [JsonPropertyName("evaluationId")]
    public Guid EvaluationId { get; init; }

    [JsonPropertyName("riskScore")]
    public int RiskScore { get; init; }

    [JsonPropertyName("decision")]
    public string? Decision { get; init; }

    [JsonPropertyName("modelVersion")]
    public string? ModelVersion { get; init; }

    [JsonPropertyName("configRevision")]
    public string? ConfigRevision { get; init; }
}

/// <summary>
/// 4.12.0 (Fraud F-10): hands the installation of a request your Sentomaru filter already verified to the fraud
/// evaluation, so the evaluation can read the server's boot history of that installation.
/// </summary>
public static class SentomaruFraud
{
    /// <summary>
    /// Returns a copy that declares the installation of the Sentomaru evaluation recorded in <c>HttpContext.Items</c> by
    /// <see cref="SentomaruIntegrityAttribute"/> or <see cref="SentomaruEvaluationPipeline"/>. Unchanged when there is none
    /// (no evaluation ran on this request, it was refused, or the installation id is empty): the field is optional and
    /// an absent id is never an error.
    /// </summary>
    public static FraudEvaluationRequestDto WithInstallation(this FraudEvaluationRequestDto request, HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        return SentomaruIntegrityAttribute.Observation(context) is { Code: null, InstallationId: var id } && id != Guid.Empty
            ? request.WithInstallation(id) : request;
    }

    /// <summary>Declares <paramref name="installationId"/> (canonical lower-case UUID); an empty id leaves the request unchanged.</summary>
    public static FraudEvaluationRequestDto WithInstallation(this FraudEvaluationRequestDto request, Guid installationId)
    {
        ArgumentNullException.ThrowIfNull(request);
        return installationId == Guid.Empty ? request
            : request with { DeviceSignals = (request.DeviceSignals ?? new FraudDeviceSignalsDto()) with { InstallationId = installationId.ToString("D") } };
    }

    /// <summary>
    /// 4.23.0: declares the web session signals the consumer really observed. Every argument is optional and a null one is left out of the body, never
    /// sent as <c>false</c>; pass <c>true</c> or <c>false</c> only when the backend actually checked (<c>false</c> = "checked, not detected").
    /// <paramref name="challengeResult"/> is one of <see cref="SentomaruFraudChallengeResults"/>; any other value is dropped (the server never reads it).
    /// Members already on the request are kept when the argument is null. With every argument null the request is returned unchanged.
    /// </summary>
    public static FraudEvaluationRequestDto WithWebSignals(this FraudEvaluationRequestDto request, bool? sessionKeyMissing = null,
        bool? sessionKeyNewForAccount = null, bool? cookieReplayNoProof = null, bool? clientHintMismatch = null, string? challengeResult = null,
        bool? dbscBindingDowngrade = null, bool? dbscSessionHijack = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        var current = request.WebSignals ?? new FraudWebSignalsDto();
        var next = current with
        {
            SessionKeyMissing = sessionKeyMissing ?? current.SessionKeyMissing,
            SessionKeyNewForAccount = sessionKeyNewForAccount ?? current.SessionKeyNewForAccount,
            CookieReplayNoProof = cookieReplayNoProof ?? current.CookieReplayNoProof,
            ClientHintMismatch = clientHintMismatch ?? current.ClientHintMismatch,
            ChallengeResult = challengeResult is not null && SentomaruFraudChallengeResults.All.Contains(challengeResult) ? challengeResult : current.ChallengeResult,
            DbscBindingDowngrade = dbscBindingDowngrade ?? current.DbscBindingDowngrade,
            DbscSessionHijack = dbscSessionHijack ?? current.DbscSessionHijack,
        };
        return next == new FraudWebSignalsDto() ? request : request with { WebSignals = next };
    }

    /// <summary>
    /// 4.35.0 (Plano 46 / W-B11 + W-B12, #608): declares the Anti-ATO facts the consumer really observed (observe only on the server, points zero).
    /// A null argument is left out of the body, never sent as <c>false</c>. <paramref name="ja4Fingerprint"/> is sent only when it has the JA4 shape
    /// (36 characters, <c>[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}</c>); any other text is dropped, so the server never refuses the request for it.
    /// Members already on the request are kept when the argument is null. Needs a Sentomaru with Fraud contract v1.2: an older one does not map the members and refuses the body.
    /// </summary>
    public static FraudEvaluationRequestDto WithAntiAtoSignals(this FraudEvaluationRequestDto request, bool? leakedCredentialHit = null,
        bool? ja4Automation = null, string? ja4Fingerprint = null, bool? asnDatacenterOrTor = null, bool? cdpAutomation = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        var current = request.WebSignals ?? new FraudWebSignalsDto();
        var ja4 = ja4Fingerprint is not null && IsJa4Shape(ja4Fingerprint) ? ja4Fingerprint : null;
        var next = current with
        {
            LeakedCredentialHit = leakedCredentialHit ?? current.LeakedCredentialHit,
            Ja4Automation = ja4Automation ?? current.Ja4Automation,
            Ja4Fingerprint = ja4 ?? current.Ja4Fingerprint,
            AsnDatacenterOrTor = asnDatacenterOrTor ?? current.AsnDatacenterOrTor,
            CdpAutomation = cdpAutomation ?? current.CdpAutomation,
        };
        return next == new FraudWebSignalsDto() ? request : request with { WebSignals = next };
    }

    /// <summary>
    /// 4.35.0 (Plano 46 / W-B11, #608, ExampleBackend#1819): declares <c>leakedCredentialHit</c> from an <see cref="ISentomaruLeakedPasswordChecker"/> result.
    /// Fail-open: a check that did not complete (<see cref="SentomaruLeakedPasswordResult.Checked"/> false: disabled, timeout, error) declares nothing,
    /// never "not leaked". Only the boolean goes in the body; the password, its hash and the breach count never do.
    /// </summary>
    public static FraudEvaluationRequestDto WithLeakedCredentialCheck(this FraudEvaluationRequestDto request, SentomaruLeakedPasswordResult? result)
    {
        ArgumentNullException.ThrowIfNull(request);
        return result is { Checked: true } ? request.WithAntiAtoSignals(leakedCredentialHit: result.Compromised) : request;
    }

    private static bool IsJa4Shape(string value) =>
        value.Length == 36 && value[10] == '_' && value[23] == '_' &&
        value[..10].All(ch => char.IsAsciiDigit(ch) || ch is >= 'a' and <= 'z') &&
        value[11..23].All(char.IsAsciiHexDigitLower) && value[24..].All(char.IsAsciiHexDigitLower);

    /// <summary>
    /// 4.23.0: an OPTIONAL helper for the <c>deviceId</c> of a web evaluation when the site has no browser identifier (option A, no collection):
    /// <c>"web-" + lower-case hex(SHA-256(UTF-8("{tenant}|{user}|{browserClass}")))[..32]</c>, 36 characters. The id is per USER on purpose (a browser
    /// class shared by many users would make the velocity rule add up different people) and says "this user, on this class of browser", not a device.
    /// <paramref name="browserClass"/> is chosen by the CALLER: the browser family and operating system, lower case, hyphenated, WITHOUT any version
    /// (<c>chrome-windows</c>, <c>safari-ios</c>); a version in it makes every browser update look like a new installation. The adapter does not read
    /// the User-Agent. A part that is empty or contains <c>|</c> is refused (<see cref="ArgumentException"/>), so two different triples never join to
    /// the same text. Declared by the consumer, not verified; not a device attestation.
    /// </summary>
    public static string WebDeviceId(string tenant, string user, string browserClass)
    {
        foreach (var (name, part) in new[] { (nameof(tenant), tenant), (nameof(user), user), (nameof(browserClass), browserClass) })
            if (string.IsNullOrEmpty(part) || part.Contains('|')) throw new ArgumentException("must be non-empty and must not contain '|'", name);
        var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{tenant}|{user}|{browserClass}"));
        return "web-" + Convert.ToHexStringLower(hash)[..32];
    }

    private const int MaxCredentialChangedSeconds = 2_592_000, MaxUserAgentLength = 512, MaxRecentAccounts = 10_000;
    private const double MaxGeoDistanceKm = 20_100, MaxTimeDifferenceMinutes = 525_600;

    /// <summary>The canonical text of an IPv4 or IPv6 literal (no scope id, no port, at most 45 characters), or null.</summary>
    private static string? AddressOk(string? value)
    {
        if (value is null || value.Length is 0 or > 45 || value.Contains('%')) return null;
        return System.Net.IPAddress.TryParse(value, out var address) ? address.ToString() : null;
    }

    private static string? CountryOk(string? value) =>
        value is { Length: 2 } && value.All(char.IsAsciiLetter) ? value.ToUpperInvariant() : null;

    private static string? UserAgentOk(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl)) return null;
        return value.Length > MaxUserAgentLength ? value[..MaxUserAgentLength] : value;
    }

    private static bool Finite(double? value, double max) => value is { } v && double.IsFinite(v) && v >= 0 && v <= max;

    /// <summary>
    /// 4.24.0: declares the session signals the consumer's backend observed. Same pattern as <see cref="WithContext"/>: every argument is optional, a null one
    /// leaves what the request already carries, and a value the server could not read is DROPPED, never sent. The server itself refuses (400
    /// <c>fraud-evaluation-format</c>) only <paramref name="credentialChangedSecondsAgo"/> outside 0 to 2592000; the other bounds below are this adapter's own hygiene so a
    /// malformed value does not reach the geo module or the model: <paramref name="ipAddress"/> must be an IPv4/IPv6 literal (sent in canonical form; a port, a scope id or
    /// a host name is dropped), <paramref name="countryCode"/> two ASCII letters (sent upper case), <paramref name="clientUserAgent"/> non-blank without control characters
    /// (cut at 512 characters), <paramref name="geoDistanceKm"/> a finite number from 0 to 20100, <paramref name="timeDifferenceMinutes"/> a finite number from 0 to 525600,
    /// <paramref name="recentAccountsOnDevice"/> from 0 to 10000.
    /// <para>Privacy and effect (<c>contracts/fraud/api-v1.md</c>): the IP feeds ONLY the risk-geo counters after the evaluation is stored (and only in scopes where that module
    /// is on); it never enters the score, the decision or the reason codes. The User-Agent feeds ONLY the marker of the mismatch rule (<c>ua-declared</c>); it is not parsed,
    /// stored or returned. The boolean flags and the numbers are what score, and they are declarations the server cannot check. Send the IP and the User-Agent only if
    /// your own privacy basis allows it; omitting them loses nothing in the score.</para>
    /// </summary>
    public static FraudEvaluationRequestDto WithSessionSignals(this FraudEvaluationRequestDto request, string? ipAddress = null, bool? isDatacenterOrTor = null,
        bool? isVpnOrProxy = null, string? countryCode = null, string? clientUserAgent = null, bool? userAgentMismatch = null, double? geoDistanceKm = null,
        double? timeDifferenceMinutes = null, int? recentAccountsOnDevice = null, bool? callActive = null, bool? screenShared = null, int? credentialChangedSecondsAgo = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        var current = request.SessionSignals ?? new FraudSessionSignalsDto();
        var next = current with
        {
            IpAddress = AddressOk(ipAddress) ?? current.IpAddress,
            IsDatacenterOrTor = isDatacenterOrTor ?? current.IsDatacenterOrTor,
            IsVpnOrProxy = isVpnOrProxy ?? current.IsVpnOrProxy,
            CountryCode = CountryOk(countryCode) ?? current.CountryCode,
            ClientUserAgent = UserAgentOk(clientUserAgent) ?? current.ClientUserAgent,
            UserAgentMismatch = userAgentMismatch ?? current.UserAgentMismatch,
            GeoDistanceKm = Finite(geoDistanceKm, MaxGeoDistanceKm) ? geoDistanceKm : current.GeoDistanceKm,
            TimeDifferenceMinutes = Finite(timeDifferenceMinutes, MaxTimeDifferenceMinutes) ? timeDifferenceMinutes : current.TimeDifferenceMinutes,
            RecentAccountsOnDevice = recentAccountsOnDevice is >= 0 and <= MaxRecentAccounts ? recentAccountsOnDevice : current.RecentAccountsOnDevice,
            CallActive = callActive ?? current.CallActive,
            ScreenShared = screenShared ?? current.ScreenShared,
            CredentialChangedSecondsAgo = credentialChangedSecondsAgo is >= 0 and <= MaxCredentialChangedSeconds ? credentialChangedSecondsAgo : current.CredentialChangedSecondsAgo,
        };
        return next == new FraudSessionSignalsDto() ? request : request with { SessionSignals = next };
    }

    private static readonly string[] Platforms = ["android", "ios", "web", "windows", "macos"];
    private static readonly string[] AssuranceLevels =
        ["key-not-proven", "hardware-key", "hardware-key-app-match", "hardware-key-app-match-recent", "not-covered"];

    private const int MaxDigitRun = 5;

    // Same rules as the server (FraudRequestInput), repeated because this package does not reference the server.
    private static bool SdkVersionOk(string? value)
    {
        if (value is null || value.Length is < 3 or > 32) return false;
        var suffix = value.IndexOfAny(['-', '+']);
        var parts = (suffix < 0 ? value : value[..suffix]).Split('.');
        if (parts.Length is < 2 or > 4 || parts.Any(p => p.Length is 0 or > 9 || !p.All(char.IsAsciiDigit))) return false;
        if (suffix < 0) return true;
        var tail = value[(suffix + 1)..];
        return tail.Length is >= 1 and <= 16 && tail.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '+' or '-');
    }

    private static bool OperationOk(string? value)
    {
        if (value is null || value.Length is < 1 or > 48 || !char.IsAsciiLetter(value[0])) return false;
        var run = 0;
        foreach (var c in value)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')) return false;
            run = char.IsAsciiDigit(c) ? run + 1 : 0;
            if (run >= MaxDigitRun) return false;
        }
        return true;
    }

    /// <summary>
    /// 4.14.0: declares the segment labels. Each member is optional; one that does not match the closed format of the server
    /// (<c>platform</c> android|ios|web, <c>sdkVersion</c> a dotted version of 2 to 4 numeric parts with an optional suffix, at most 32,
    /// <c>attestationLevel</c> a step of <c>assurance-levels-v1</c> or <c>not-covered</c>, <c>operation</c> 1 to 48 of <c>[0-9A-Za-z._-]</c>, starting with a
    /// letter, no run of 5 digits) is dropped, never sent, so a label
    /// can never turn the evaluation into a 400. Members already on the request are kept when the argument is null.
    /// </summary>
    public static FraudEvaluationRequestDto WithContext(this FraudEvaluationRequestDto request, string? platform = null,
        string? sdkVersion = null, string? attestationLevel = null, string? operation = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        var current = request.Context ?? new FraudSegmentContextDto();
        var next = current with
        {
            Platform = platform is not null && Platforms.Contains(platform) ? platform : current.Platform,
            SdkVersion = SdkVersionOk(sdkVersion) ? sdkVersion : current.SdkVersion,
            AttestationLevel = attestationLevel is not null && AssuranceLevels.Contains(attestationLevel) ? attestationLevel : current.AttestationLevel,
            Operation = OperationOk(operation) ? operation : current.Operation,
        };
        return next == new FraudSegmentContextDto() ? request : request with { Context = next };
    }

    /// <summary>
    /// 4.14.0: declares the operation name the Sentomaru filter of this request protected (the route's own name from
    /// <see cref="SentomaruIntegrityAttribute"/> or <see cref="SentomaruEvaluationOptions"/>, never read from the client). Unchanged when no filter ran
    /// on this request or the name does not match the format. This is the only label the adapter knows by itself: the evaluation answer carries
    /// neither the platform nor the SDK version nor an assurance level, so those come from <see cref="WithContext"/> if the consumer has them.
    /// </summary>
    public static FraudEvaluationRequestDto WithOperation(this FraudEvaluationRequestDto request, HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(SentomaruIntegrityAttribute.OperationItem, out var value) && value is string name
            ? request.WithContext(operation: name) : request;
    }
}
