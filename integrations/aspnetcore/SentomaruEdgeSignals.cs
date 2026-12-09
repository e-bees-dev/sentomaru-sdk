using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// Plano 46 / W-B14 (#609): what the origin needs to trust and read the <c>X-Sentomaru-Edge-*</c> headers the edge connectors
/// forward (Cloudflare Worker, AWS CloudFront, Fastly Compute, Envoy, NGINX). OFF while <see cref="SharedSecret"/> is null:
/// nothing is read. Every list is the consumer's own; an empty list means the matching signal is never declared (it stays
/// UNKNOWN for the server), never "clean". This is the web evaluation path (<see cref="SentomaruEdgeWebSignalExtensions"/>), trusted by
/// a shared secret; the Fraud Anti-ATO path is <see cref="SentomaruEdgeSignalsOptions"/>.
/// </summary>
public sealed class SentomaruEdgeWebSignalOptions
{
    /// <summary>The secret the edge puts in <c>X-Sentomaru-Edge-Auth</c> (16 to 512 visible ASCII characters). Null: off.</summary>
    public string? SharedSecret { get; set; }

    /// <summary>ASNs the consumer treats as datacenter or Tor exit (declares <c>WEB_ASN_DATACENTER_OR_TOR</c>).</summary>
    public ISet<long> DatacenterAsns { get; } = new HashSet<long>();

    /// <summary>JA4 fingerprints (lower case) the consumer treats as automation (declares <c>WEB_JA4_AUTOMATION</c>).</summary>
    public ISet<string> AutomationJa4 { get; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>An edge bot score (1 to 99) BELOW this value declares <c>WEB_AUTOMATION_HINT</c> DETECTED; at or above it, NOT_DETECTED. Null: not read.</summary>
    public int? BotScoreAutomatedBelow { get; set; }

    /// <summary>
    /// 4.42.0 (Plano 46 / W-B12, w191): also send the trusted edge's <c>X-Sentomaru-Edge-ASN</c> as the evaluation's <c>asn</c> member, for the server's
    /// datacenter list match. Default false. Turn it on ONLY for sites with <c>AcceptEnforce</c> (contract v2; a v1 call never carries it) whose server has
    /// <c>SENTOMARU_WEB_ASN_MATCH</c> on and is not production: any other server refuses the body and the evaluation is lost (fail-open outcome).
    /// </summary>
    public bool SendAsn { get; set; }

    /// <summary>Every configuration error (empty when valid); the DI registration refuses to start with any.</summary>
    public IEnumerable<string> Validate()
    {
        if (SharedSecret is { } secret && !SentomaruEdgeSignals.ValidSecret(secret))
            yield return "Sentomaru edge signals: SharedSecret must be 16 to 512 visible ASCII characters without spaces.";
        if (BotScoreAutomatedBelow is < 2 or > 99)
            yield return "Sentomaru edge signals: BotScoreAutomatedBelow must be between 2 and 99.";
        if (AutomationJa4.Any(j => !SentomaruEdgeSignals.ValidJa4(j)))
            yield return "Sentomaru edge signals: every AutomationJa4 entry is [a-z0-9_]{1,64}.";
        if (DatacenterAsns.Any(a => a is < 1 or > uint.MaxValue))
            yield return "Sentomaru edge signals: every DatacenterAsns entry is 1 to 4294967295.";
    }
}

/// <summary>
/// 4.35.0 (Plano 46 / W-B12 + W-B14, #608/#609): when the integrator trusts its edge, which headers of the edge connectors
/// (<c>integrations/edge/*</c>) become declared Anti-ATO web signals. Off by default: a client reaching the origin without the edge can forge
/// every <c>X-Sentomaru-Edge-*</c> header. 4.37.0: the switch alone is no longer enough; the request must also carry the edge's proof,
/// exactly one <c>X-Sentomaru-Edge-Auth</c> equal (fixed-time) to <see cref="SharedSecret"/>, the same proof as the web evaluation path
/// (<see cref="SentomaruEdgeWebSignalOptions"/>). With the switch on and no valid secret nothing is read (fail closed).
/// </summary>
public sealed class SentomaruEdgeSignalsOptions
{
    public const string DefaultSectionName = "Sentomaru:EdgeSignals";

    /// <summary>Opt-in (default false). False: the headers are never read.</summary>
    public bool TrustEdgeHeaders { get; set; }

    /// <summary>
    /// 4.37.0: the secret the edge puts in <c>X-Sentomaru-Edge-Auth</c> (16 to 512 visible ASCII characters, the same value configured on the
    /// connector). Required when <see cref="TrustEdgeHeaders"/> is true: null or invalid, nothing is read. Keep it in a secret store, never in a file.
    /// </summary>
    public string? SharedSecret { get; set; }

    /// <summary>
    /// The <c>X-Sentomaru-Edge-Provider</c> values the integrator runs, as the connectors stamp them: <c>cloudflare</c>, <c>aws-cloudfront</c>,
    /// <c>fastly-compute</c>, <c>envoy</c>, <c>nginx</c>. 4.37.0: the short names of the 4.35.0 docs (<c>cloudfront</c>, <c>fastly</c>) are still
    /// accepted as aliases of the stamped names. Empty: nothing is read.
    /// </summary>
    public ISet<string> TrustedProviders { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The integrator's own list of datacenter or Tor ASNs (no list is downloaded by the adapter). An ASN in the list declares
    /// <c>asnDatacenterOrTor: true</c>; an ASN outside it declares nothing (the list is partial: absent never means "clean").
    /// </summary>
    public ISet<long> DatacenterOrTorAsns { get; set; } = new HashSet<long>();

    /// <summary>4.37.0: every configuration error (empty when valid), for an integrator that binds <see cref="DefaultSectionName"/> and validates at startup.</summary>
    public IEnumerable<string> Validate()
    {
        if (TrustEdgeHeaders && !SentomaruEdgeSignals.ValidSecret(SharedSecret))
            yield return "Sentomaru edge signals: TrustEdgeHeaders requires SharedSecret, 16 to 512 visible ASCII characters without spaces.";
        if (TrustedProviders.Any(p => !SentomaruEdgeSignals.Providers.Contains(SentomaruEdgeSignals.CanonicalProvider(p))))
            yield return "Sentomaru edge signals: every TrustedProviders entry is cloudflare, aws-cloudfront, fastly-compute, envoy or nginx.";
    }
}

/// <summary>4.35.0: what a trusted edge said about the request. Never logged by the adapter.</summary>
public sealed record SentomaruEdgeObservation(string Provider, string? Ja4, long? Asn);

/// <summary>4.35.0 (Plano 46, #608): reads the trusted edge headers and maps them to the Fraud <c>webSignals</c> of contract v1.2.</summary>
public static class SentomaruEdgeSignals
{
    public const string ProviderHeader = "X-Sentomaru-Edge-Provider";
    public const string Ja4Header = "X-Sentomaru-Edge-JA4";
    public const string AsnHeader = "X-Sentomaru-Edge-ASN";
    public const string AuthHeader = "X-Sentomaru-Edge-Auth";
    public const string BotScoreHeader = "X-Sentomaru-Edge-Bot-Score";

    /// <summary>
    /// The observation, or null when the edge is not trusted (switch off, no valid <see cref="SentomaruEdgeSignalsOptions.SharedSecret"/>, or no
    /// single matching <c>X-Sentomaru-Edge-Auth</c>), or the provider is absent, unknown or not in <see cref="SentomaruEdgeSignalsOptions.TrustedProviders"/>.
    /// </summary>
    public static SentomaruEdgeObservation? Read(IHeaderDictionary headers, SentomaruEdgeSignalsOptions options)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.TrustEdgeHeaders || options.TrustedProviders.Count == 0) return null;
        if (!ValidSecret(options.SharedSecret) || !Trusted(headers, options.SharedSecret!)) return null;
        if (Single(headers, ProviderHeader) is not { } stamped) return null;
        var provider = CanonicalProvider(stamped);
        if (!Providers.Contains(provider) || !options.TrustedProviders.Any(p => CanonicalProvider(p) == provider)) return null;
        var ja4 = Single(headers, Ja4Header);
        long? asn = Single(headers, AsnHeader) is { } text && long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 ? n : null;
        return new SentomaruEdgeObservation(provider, string.IsNullOrEmpty(ja4) ? null : ja4, asn);
    }

    /// <summary>
    /// Adds what a trusted edge said: the JA4 text as <c>ja4Fingerprint</c> (the server matches its curated table; a text outside the JA4 shape is
    /// dropped) and <c>asnDatacenterOrTor: true</c> only for an ASN of the integrator's list. Untrusted or absent: the request comes back unchanged.
    /// </summary>
    public static FraudEvaluationRequestDto WithEdgeSignals(this FraudEvaluationRequestDto request, IHeaderDictionary headers, SentomaruEdgeSignalsOptions options)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (Read(headers, options) is not { } edge) return request;
        bool? datacenter = edge.Asn is { } asn && options.DatacenterOrTorAsns.Contains(asn) ? true : null;
        return request.WithAntiAtoSignals(ja4Fingerprint: edge.Ja4, asnDatacenterOrTor: datacenter);
    }

    private static string? Single(IHeaderDictionary headers, string name) =>
        headers.TryGetValue(name, out var values) && values.Count == 1 && values[0] is { Length: > 0 and <= 64 } v ? v.Trim() : null;

    /// <summary>W-B14 (#609), web evaluation path: the providers the connectors stamp (the values the edge sends, not those of <see cref="SentomaruEdgeSignalsOptions.TrustedProviders"/>).</summary>
    public static IReadOnlySet<string> Providers { get; } =
        new HashSet<string>(StringComparer.Ordinal) { "cloudflare", "aws-cloudfront", "fastly-compute", "envoy", "nginx" };

    /// <summary>4.37.0: the stamped provider name for a configured or received one (lower case; <c>cloudfront</c> and <c>fastly</c>, the 4.35.0 short names, are aliases).</summary>
    internal static string CanonicalProvider(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "cloudfront" => "aws-cloudfront",
        "fastly" => "fastly-compute",
        var other => other ?? "",
    };

    internal static bool ValidSecret(string? secret) =>
        secret is { Length: >= 16 and <= 512 } && secret.All(c => c is >= '!' and <= '~');

    internal static bool ValidJa4(string? value) =>
        value is { Length: >= 1 and <= 64 } && value.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_');

    /// <summary>
    /// W-B14 (#609), web evaluation path: the observe-only web signals the trusted edge supports for this request, ONLY when the
    /// request came through a trusted edge: exactly one <c>X-Sentomaru-Edge-Auth</c> equal (fixed-time) to the configured secret and a
    /// known provider. Anything else yields nothing, so a client that sends these headers itself declares nothing. A malformed value is
    /// dropped, never guessed. The client IP and the WAF rule are never read.
    /// </summary>
    public static IReadOnlyList<(string SignalId, string State)> Read(IHeaderDictionary headers, SentomaruEdgeWebSignalOptions options)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(options);
        if (options.SharedSecret is not { Length: > 0 } secret || !Trusted(headers, secret)) return [];
        if (SingleValue(headers, ProviderHeader) is not { } provider || !Providers.Contains(provider)) return [];

        var signals = new List<(string, string)>();
        if (options.DatacenterAsns.Count > 0 && SingleValue(headers, AsnHeader) is { } asnText)
        {
            var digits = asnText.StartsWith("AS", StringComparison.Ordinal) ? asnText[2..] : asnText;
            if (digits.Length is >= 1 and <= 10 && digits.All(char.IsAsciiDigit) && long.TryParse(digits, out var asn) && asn is >= 1 and <= uint.MaxValue)
                signals.Add((SentomaruWebSignals.AsnDatacenterOrTor, options.DatacenterAsns.Contains(asn) ? SentomaruWebSignalStates.Detected : SentomaruWebSignalStates.NotDetected));
        }
        if (options.AutomationJa4.Count > 0 && SingleValue(headers, Ja4Header) is { } ja4Text)
        {
            var ja4 = ja4Text.ToLowerInvariant();
            if (ValidJa4(ja4))
                signals.Add((SentomaruWebSignals.Ja4Automation, options.AutomationJa4.Contains(ja4) ? SentomaruWebSignalStates.Detected : SentomaruWebSignalStates.NotDetected));
        }
        if (options.BotScoreAutomatedBelow is { } below && SingleValue(headers, BotScoreHeader) is { } scoreText &&
            scoreText.Length is 1 or 2 && scoreText.All(char.IsAsciiDigit) && int.Parse(scoreText, CultureInfo.InvariantCulture) is >= 1 and <= 99 and var score)
        {
            signals.Add((SentomaruWebSignals.AutomationHint, score < below ? SentomaruWebSignalStates.Detected : SentomaruWebSignalStates.NotDetected));
        }
        return signals;
    }

    /// <summary>
    /// The consumer's own declarations plus the edge's for the ids the consumer did not declare: the consumer's judgment is never
    /// overridden, and no id repeats (so <see cref="SentomaruWeb.TryBuild"/> accepts the result).
    /// </summary>
    public static IReadOnlyList<(string SignalId, string State)> Merge(IEnumerable<(string SignalId, string State)> declared,
        IEnumerable<(string SignalId, string State)> edge)
    {
        var result = declared.ToList();
        var seen = new HashSet<string>(result.Select(s => s.SignalId), StringComparer.Ordinal);
        result.AddRange(edge.Where(s => seen.Add(s.SignalId)));
        return result;
    }

    /// <summary>
    /// 4.42.0 (Plano 46 / W-B12, w191): the ASN of a request that came through a trusted edge, for the evaluation's <c>asn</c> member; null when
    /// <see cref="SentomaruEdgeWebSignalOptions.SendAsn"/> is off, the edge is not trusted (same proof as <see cref="Read(IHeaderDictionary, SentomaruEdgeWebSignalOptions)"/>),
    /// the header is absent or repeated, or the value is not 1 to 4294967295 (digits, optionally after <c>AS</c>). Independent of
    /// <see cref="SentomaruEdgeWebSignalOptions.DatacenterAsns"/>: the server matches its own list.
    /// </summary>
    public static long? ReadAsn(IHeaderDictionary headers, SentomaruEdgeWebSignalOptions options)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.SendAsn || options.SharedSecret is not { Length: > 0 } secret || !ValidSecret(secret) || !Trusted(headers, secret)) return null;
        if (SingleValue(headers, ProviderHeader) is not { } provider || !Providers.Contains(provider)) return null;
        return SingleValue(headers, AsnHeader) is { } text ? ParseAsn(text) : null;
    }

    private static long? ParseAsn(string text)
    {
        var digits = text.StartsWith("AS", StringComparison.Ordinal) ? text[2..] : text;
        return digits.Length is >= 1 and <= 10 && digits.All(char.IsAsciiDigit) && long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var asn)
            && asn is >= 1 and <= uint.MaxValue ? asn : null;
    }

    private static bool Trusted(IHeaderDictionary headers, string secret)
    {
        if (SingleValue(headers, AuthHeader) is not { } presented) return false;
        var a = SHA256.HashData(Encoding.UTF8.GetBytes(presented));
        var b = SHA256.HashData(Encoding.UTF8.GetBytes(secret));
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static string? SingleValue(IHeaderDictionary headers, string name) =>
        headers.TryGetValue(name, out var values) && values.Count == 1 && !string.IsNullOrEmpty(values[0]) && values[0]!.Length <= 512 ? values[0] : null;
}

public static class SentomaruEdgeWebSignalExtensions
{
    /// <summary>
    /// Plano 46 / W-B14 (#609): registers <see cref="SentomaruEdgeWebSignalOptions"/> (validated at startup). Off unless
    /// <see cref="SentomaruEdgeWebSignalOptions.SharedSecret"/> is set.
    /// </summary>
    public static IServiceCollection AddSentomaruEdgeWebSignals(this IServiceCollection services, Action<SentomaruEdgeWebSignalOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        services.AddOptions<SentomaruEdgeWebSignalOptions>().Configure(configure)
            .Validate(o => !o.Validate().Any(), "Invalid Sentomaru edge signal options (SharedSecret 16-512 visible ASCII, BotScoreAutomatedBelow 2-99, JA4 [a-z0-9_]{1,64}, ASN 1-4294967295).")
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// Plano 46 / W-B14 (#609): the web evaluation of this request with the trusted edge's signals added to <paramref name="signals"/>
    /// (<see cref="SentomaruEdgeSignals.Merge"/>). Without <see cref="AddSentomaruEdgeWebSignals"/> or with the edge not trusted it is
    /// exactly <see cref="ISentomaruWebPolicyEvaluator.EvaluateAsync"/>. Observe-only signals: the answer stays advisory.
    /// </summary>
    public static Task<WebPolicyEvaluationOutcome> EvaluateWithEdgeSignalsAsync(this ISentomaruWebPolicyEvaluator evaluator, HttpContext context,
        string? origin, string operation, IEnumerable<(string SignalId, string State)> signals, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(evaluator);
        ArgumentNullException.ThrowIfNull(context);
        var options = context.RequestServices?.GetService<IOptions<SentomaruEdgeWebSignalOptions>>()?.Value;
        var asn = options is null ? null : SentomaruEdgeSignals.ReadAsn(context.Request.Headers, options);
        // 4.42.0 (w191): with SendAsn on and a trusted edge ASN, the overload that carries it (v2 sites only); otherwise exactly the call of before.
        return asn is null
            ? evaluator.EvaluateAsync(origin, operation, WithEdgeSignals(context, signals), cancellationToken)
            : evaluator.EvaluateAsync(origin, operation, WithEdgeSignals(context, signals), asn, cancellationToken);
    }

    /// <summary>The declared signals plus the trusted edge's, read with the registered options (none registered: unchanged).</summary>
    public static IReadOnlyList<(string SignalId, string State)> WithEdgeSignals(HttpContext context, IEnumerable<(string SignalId, string State)> signals)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(signals);
        var options = context.RequestServices?.GetService<IOptions<SentomaruEdgeWebSignalOptions>>()?.Value;
        return options is null
            ? signals.ToList()
            : SentomaruEdgeSignals.Merge(signals, SentomaruEdgeSignals.Read(context.Request.Headers, options));
    }
}
