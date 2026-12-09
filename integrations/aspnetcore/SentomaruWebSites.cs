using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.28.0 (#587): configuration of one web site/brand served by a multi-origin backend.
/// Each site maps one or more browser <see cref="Origins"/> to a Sentomaru scope and workload credential.
/// </summary>
public sealed class SentomaruWebSiteOptions
{
    public IList<string> Origins { get; set; } = [];
    public string? RouteKey { get; set; }
    public string? Organization { get; set; }
    public string App { get; set; } = "";
    public string Environment { get; set; } = "";
    public string WorkloadToken { get; set; } = "";
    /// <summary>Optional separate credential for anonymous CSP report relay so CSP traffic never consumes the policy evaluation budget. Falls back to <see cref="WorkloadToken"/>.</summary>
    public string? CspWorkloadToken { get; set; }
    public bool PolicyEnabled { get; set; }
    public bool AcceptEnforce { get; set; }
    public bool CspRelayEnabled { get; set; }
    public bool SessionProofEnabled { get; set; }
    public bool LoginFraudEnabled { get; set; }
    public bool PasskeyEnabled { get; set; }

    /// <summary>
    /// ExampleBackend#1837: per-operation gate of <see cref="ISentomaruWebLoginFraudReporter"/>. An operation listed here (e.g. <c>"pix_payment": true</c>)
    /// is reported or not by its own value, whatever <see cref="LoginFraudEnabled"/> says; an operation not listed follows
    /// <see cref="LoginFraudEnabled"/>, as before. Empty by default (unchanged behaviour).
    /// </summary>
    public Dictionary<string, bool> FraudOperationGates { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// ExampleBackend#1837: the WebAuthn relying party id of this site, used by <see cref="ISentomaruPasskeyWitness.RemoveCredentialEverywhereAsync"/>.
    /// Null: the site matches an rpId equal to the host of one of its <see cref="Origins"/> or a registrable suffix of it.
    /// </summary>
    public string? RpId { get; set; }
}

/// <summary>ExampleBackend#1837: which session-proof signals <see cref="ISentomaruWebSessionGuard.VerifyProofAsync"/> forwards to the web policy.</summary>
public enum SentomaruSessionProofSignalForwarding
{
    /// <summary>Every signal the proof check returned (the behaviour up to 4.38.0; default).</summary>
    All = 0,

    /// <summary>
    /// Only the session-proof contract: <c>WEB_SESSION_KEY_MISSING</c>, <c>WEB_COOKIE_REPLAY_NO_PROOF</c> and
    /// <c>WEB_SESSION_KEY_NEW_FOR_ACCOUNT</c>, each only in <c>DETECTED</c>, <c>NOT_DETECTED</c> or <c>UNKNOWN</c>. Anything else is dropped.
    /// </summary>
    Contract = 1,

    /// <summary>Nothing is forwarded: the host reads <see cref="WebSessionGuardOutcome.Signals"/> and decides on its own.</summary>
    None = 2,
}

/// <summary>
/// 4.28.0 (#587): multi-site web configuration for <see cref="ISentomaruSiteRouter"/>,
/// <see cref="ISentomaruWebPolicyEvaluator"/> and <see cref="ISentomaruCspReportRelay"/>.
/// </summary>
public sealed class SentomaruWebSitesOptions
{
    public const string DefaultSectionName = "Sentomaru:WebSites";

    public bool Enabled { get; set; } = true;
    public Uri? BaseAddress { get; set; }
    public string? DefaultOrganization { get; set; }
    /// <summary>4.29.0 (#587): host secret used to derive HMAC-SHA256 pseudonyms for <c>sessionRef</c> and <c>subjectRef</c>. Never sent to Sentomaru.</summary>
    public string? SessionPseudonymKey { get; set; }
    /// <summary>4.33.0 (ExampleBackend#1805): optional host delegate overriding <c>sessionRef</c> derivation (allows keeping existing ws-/wu- schemes without SessionPseudonymKey).</summary>
    public Func<SentomaruWebSessionOwner, string?>? SessionRefDeriver { get; set; }
    /// <summary>4.33.0 (ExampleBackend#1805): optional host delegate overriding <c>subjectRef</c> derivation.</summary>
    public Func<SentomaruWebSessionOwner, string?>? SubjectRefDeriver { get; set; }
    public int MaxPerMinutePerSite { get; set; } = 300;

    /// <summary>
    /// ExampleBackend#1837: optional limit of calls in flight per site for the web session proof check and for the web login fraud reporter (each its own
    /// limiter), next to <see cref="MaxPerMinutePerSite"/>. A call over the limit is dropped (fail-open, outcome <c>dropped</c>), never queued.
    /// 0 (default): off, as before.
    /// </summary>
    public int MaxConcurrentPerSite { get; set; }

    /// <summary>
    /// 4.40.0 (ExampleBackend#1837): per-minute window of <see cref="ISentomaruWebSessionGuard.VerifyProofAsync"/> alone. <c>null</c> (default) keeps the
    /// 4.39.0 behaviour: the proof shares the value of <see cref="MaxPerMinutePerSite"/>. <c>0</c> turns the proof window off, leaving only
    /// <see cref="MaxConcurrentPerSite"/> (when set); a positive value is the proof's own window. Read when the site's limiter is first built.
    /// </summary>
    public int? SessionProofMaxPerMinutePerSite { get; set; }

    /// <summary>
    /// 4.40.0 (ExampleBackend#1837): when <c>true</c>, a session guard call (key registration, deletion, nonce or proof) that ends in an exception
    /// reports <c>Outcome = "exception"</c> instead of <c>"error"</c>, which stays the outcome of an answer without body. Default <c>false</c>
    /// keeps the 4.39.0 outcome. <see cref="WebSessionGuardOutcome.ExceptionType"/> is filled either way.
    /// </summary>
    public bool SessionGuardExceptionOutcome { get; set; }

    /// <summary>
    /// ExampleBackend#1837: deadline of one <see cref="ISentomaruWebLoginFraudReporter"/> call, in milliseconds (100 to 30000), including
    /// <c>ObserveLogin</c>, which has no caller token. Past it the report ends as <c>timeout</c>. 0 (default): off, only the HttpClient timeout
    /// bounds the wait, as before.
    /// </summary>
    public int LoginFraudTimeoutMilliseconds { get; set; }

    /// <summary>ExampleBackend#1837: which proof signals reach the web policy. Default <see cref="SentomaruSessionProofSignalForwarding.All"/> (unchanged).</summary>
    public SentomaruSessionProofSignalForwarding SessionProofPolicySignals { get; set; } = SentomaruSessionProofSignalForwarding.All;

    /// <summary>
    /// ExampleBackend#1837 (privacy and hardening, on by default): largest response body the <c>Sentomaru.AspNetCore.WebSites</c> client buffers, in
    /// bytes (4096 to 16 MiB). A larger answer fails the call, which each component treats as fail-open. Default 1 MiB.
    /// </summary>
    public int MaxResponseBytes { get; set; } = 1_048_576;
    public int PolicyTimeoutMilliseconds { get; set; } = 1500;

    /// <summary>
    /// 4.43.0 (ExampleBackend#1837): deadline of the web session guard's calls (session key registration and deletion, nonce and proof), in
    /// milliseconds (100 to 30000). The per-site client's <c>HttpClient.Timeout</c> grows to cover it, so the longer guard deadline is never
    /// cut by the policy deadline; the web policy calls keep <see cref="PolicyTimeoutMilliseconds"/>, and the caller's token still cancels.
    /// Null (default): the guard calls keep <see cref="PolicyTimeoutMilliseconds"/>, exactly as in 4.42.0.
    /// </summary>
    public int? SessionGuardTimeoutMilliseconds { get; set; }
    public int CspRelayTimeoutMilliseconds { get; set; } = 1500;
    public int CspMaxConcurrency { get; set; } = 8;
    public int CspMaxPerMinutePerSite { get; set; } = 600;
    public int CspMaxBodyBytes { get; set; } = 65_536;
    /// <summary>When true, <c>MapSentomaruCspRelay</c> returns 404 (unknown site), 413 (body too large) and 415 (unsupported content type) instead of always returning 204.</summary>
    public bool CspStrictStatusCodes { get; set; }
    /// <summary>4.29.0 (#587): optional built-in circuit breaker for multi-site HTTP calls (off by default).</summary>
    public SentomaruCircuitBreakerOptions CircuitBreaker { get; set; } = new();
    /// <summary>Plano 46 / W-B15 (#607): per-operation resilience mode (default FailOpen; critical ops may opt into FailClosed).</summary>
    public Dictionary<string, SentomaruResilienceMode> OperationResilience { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public IList<SentomaruWebSiteOptions> Sites { get; set; } = [];
}

/// <summary>Resolved multi-site target ready to invoke Sentomaru web endpoints for a specific scope.</summary>
public sealed record SentomaruResolvedSite(
    string Organization,
    string App,
    string Environment,
    string WorkloadToken,
    string CspWorkloadToken,
    bool PolicyEnabled,
    bool AcceptEnforce,
    bool CspRelayEnabled,
    ISentomaruClient Client,
    bool SessionProofEnabled = false,
    bool LoginFraudEnabled = false,
    bool PasskeyEnabled = false)
{
    /// <summary>ExampleBackend#1837: per-operation fraud gates of the site (see <see cref="SentomaruWebSiteOptions.FraudOperationGates"/>).</summary>
    public IReadOnlyDictionary<string, bool> FraudOperationGates { get; init; } = new Dictionary<string, bool>();

    /// <summary>ExampleBackend#1837: the configured relying party id of the site, or null.</summary>
    public string? RpId { get; init; }

    /// <summary>ExampleBackend#1837: the normalized origins of the site.</summary>
    public IReadOnlyList<string> Origins { get; init; } = [];

    /// <summary>ExampleBackend#1837: whether <c>ISentomaruWebLoginFraudReporter</c> reports <paramref name="operation"/> for this site.</summary>
    public bool FraudEnabledFor(string? operation) =>
        operation is not null && FraudOperationGates.TryGetValue(operation, out var gate) ? gate : LoginFraudEnabled;

    /// <summary>
    /// ExampleBackend#1837: whether a WebAuthn rpId belongs to this site: equal to <see cref="RpId"/> when configured, else equal to the host of one of
    /// its origins or a registrable suffix of it (the WebAuthn rule).
    /// </summary>
    public bool MatchesRpId(string rpId)
    {
        var wanted = rpId.Trim().TrimEnd('.').ToLowerInvariant();
        if (wanted.Length == 0) return false;
        if (!string.IsNullOrWhiteSpace(RpId)) return string.Equals(RpId.Trim().TrimEnd('.'), wanted, StringComparison.OrdinalIgnoreCase);
        foreach (var origin in Origins)
        {
            if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri)) continue;
            var host = uri.Host.ToLowerInvariant();
            if (host == wanted || (wanted.Contains('.') && host.EndsWith("." + wanted, StringComparison.Ordinal))) return true;
        }
        return false;
    }
}

/// <summary>
/// 4.28.0 (#587): optional telemetry sink for host applications (Prometheus, OpenTelemetry, etc.)
/// to observe SDK web policy and CSP relay outcomes without writing custom HTTP clients.
/// </summary>
public interface ISentomaruTelemetrySink
{
    void OnWebPolicy(string outcome, string operation, string app);
    void OnCspRelay(string outcome, string app);
    void OnWebSessionProof(string outcome, string app) { }
    void OnWebLoginFraud(string outcome, string operation, string app) { }
    void OnPasskeyWitness(string outcome, string app) { }
    void OnFraudOutcomeDispatch(string outcome, int count) { }
}

internal sealed class NullSentomaruTelemetrySink : ISentomaruTelemetrySink
{
    public void OnWebPolicy(string outcome, string operation, string app) { }
    public void OnCspRelay(string outcome, string app) { }
}

/// <summary>
/// 4.28.0 (#587): resolves a Sentomaru scope and <see cref="ISentomaruClient"/> from a browser <c>Origin</c>
/// or configured <c>App</c> slug.
/// </summary>
public interface ISentomaruSiteRouter
{
    SentomaruResolvedSite? ResolveByOrigin(string? origin);
    SentomaruResolvedSite? ResolveByApp(string? app);
    SentomaruResolvedSite? ResolveByRouteKey(string? routeKey);

    /// <summary>ExampleBackend#1837: every configured site that resolves, one per Sentomaru scope (organization, app, environment), in configuration order.</summary>
    IReadOnlyList<SentomaruResolvedSite> ResolveAll() => [];
}

internal sealed class SentomaruSiteRouter(
    IHttpClientFactory httpClientFactory,
    IOptionsMonitor<SentomaruWebSitesOptions> optionsMonitor,
    ILogger<SentomaruClient> clientLogger) : ISentomaruSiteRouter
{
    internal const string HttpClientName = "Sentomaru.AspNetCore.WebSites";

    public SentomaruResolvedSite? ResolveByOrigin(string? origin)
    {
        var current = optionsMonitor.CurrentValue;
        if (!current.Enabled || string.IsNullOrWhiteSpace(origin)) return null;
        var normalized = NormalizeOrigin(origin);
        if (normalized is null) return null;
        var site = current.Sites.FirstOrDefault(s =>
            s.Origins.Any(o => string.Equals(NormalizeOrigin(o), normalized, StringComparison.OrdinalIgnoreCase)));
        return site is null ? null : Build(current, site);
    }

    public SentomaruResolvedSite? ResolveByApp(string? app)
    {
        var current = optionsMonitor.CurrentValue;
        if (!current.Enabled || string.IsNullOrWhiteSpace(app)) return null;
        var site = current.Sites.FirstOrDefault(s => string.Equals(s.App, app, StringComparison.OrdinalIgnoreCase));
        return site is null ? null : Build(current, site);
    }

    public SentomaruResolvedSite? ResolveByRouteKey(string? routeKey)
    {
        var current = optionsMonitor.CurrentValue;
        if (!current.Enabled || string.IsNullOrWhiteSpace(routeKey)) return null;
        var trimmed = routeKey.Trim();
        var site = current.Sites.FirstOrDefault(s =>
            !string.IsNullOrWhiteSpace(s.RouteKey) && string.Equals(s.RouteKey.Trim(), trimmed, StringComparison.OrdinalIgnoreCase));
        return site is null ? null : Build(current, site);
    }

    public IReadOnlyList<SentomaruResolvedSite> ResolveAll()
    {
        var current = optionsMonitor.CurrentValue;
        if (!current.Enabled) return [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var all = new List<SentomaruResolvedSite>();
        foreach (var site in current.Sites)
        {
            if (Build(current, site) is { } resolved && seen.Add($"{resolved.Organization}|{resolved.App}|{resolved.Environment}"))
                all.Add(resolved);
        }
        return all;
    }

    private SentomaruResolvedSite? Build(SentomaruWebSitesOptions root, SentomaruWebSiteOptions site)
    {
        var org = string.IsNullOrWhiteSpace(site.Organization) ? root.DefaultOrganization : site.Organization;
        if (string.IsNullOrWhiteSpace(org) || string.IsNullOrWhiteSpace(site.App) ||
            string.IsNullOrWhiteSpace(site.Environment) || string.IsNullOrWhiteSpace(site.WorkloadToken))
            return null;

        var timeoutMs = Math.Clamp(root.PolicyTimeoutMilliseconds, 100, 30_000);
        var clientOptions = new SentomaruClientOptions
        {
            BaseAddress = root.BaseAddress,
            Org = org.Trim(),
            App = site.App.Trim(),
            Env = site.Environment.Trim(),
            WorkloadToken = site.WorkloadToken.Trim(),
            Timeout = TimeSpan.FromMilliseconds(timeoutMs),
            WebSessionTimeout = root.SessionGuardTimeoutMilliseconds is { } sessionMs
                ? TimeSpan.FromMilliseconds(Math.Clamp(sessionMs, 100, 30_000))
                : null,
        };
        var http = httpClientFactory.CreateClient(HttpClientName);
        if (root.BaseAddress is not null && http.BaseAddress is null)
            http.BaseAddress = root.BaseAddress;

        var cspToken = string.IsNullOrWhiteSpace(site.CspWorkloadToken)
            ? clientOptions.WorkloadToken
            : site.CspWorkloadToken.Trim();

        var client = new SentomaruClient(http, Options.Create(clientOptions), clientLogger);
        return new SentomaruResolvedSite(
            clientOptions.Org,
            clientOptions.App,
            clientOptions.Env,
            clientOptions.WorkloadToken,
            cspToken,
            site.PolicyEnabled,
            site.AcceptEnforce,
            site.CspRelayEnabled,
            client,
            site.SessionProofEnabled,
            site.LoginFraudEnabled,
            site.PasskeyEnabled)
        {
            FraudOperationGates = new Dictionary<string, bool>(site.FraudOperationGates ?? [], StringComparer.OrdinalIgnoreCase),
            RpId = string.IsNullOrWhiteSpace(site.RpId) ? null : site.RpId.Trim(),
            Origins = [.. site.Origins.Select(NormalizeOrigin).OfType<string>()],
        };
    }

    internal static string? NormalizeOrigin(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme is not ("https" or "http")) return null;
        return uri.IsDefaultPort
            ? $"{uri.Scheme.ToLowerInvariant()}://{uri.Host.ToLowerInvariant()}"
            : $"{uri.Scheme.ToLowerInvariant()}://{uri.Host.ToLowerInvariant()}:{uri.Port}";
    }
}
