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
    public int MaxPerMinutePerSite { get; set; } = 300;
    public int PolicyTimeoutMilliseconds { get; set; } = 1500;
    public int CspRelayTimeoutMilliseconds { get; set; } = 1500;
    public int CspMaxConcurrency { get; set; } = 8;
    public int CspMaxPerMinutePerSite { get; set; } = 600;
    public int CspMaxBodyBytes { get; set; } = 65_536;
    /// <summary>When true, <c>MapSentomaruCspRelay</c> returns 404 (unknown site), 413 (body too large) and 415 (unsupported content type) instead of always returning 204.</summary>
    public bool CspStrictStatusCodes { get; set; }
    /// <summary>4.29.0 (#587): optional built-in circuit breaker for multi-site HTTP calls (off by default).</summary>
    public SentomaruCircuitBreakerOptions CircuitBreaker { get; set; } = new();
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
    bool PasskeyEnabled = false);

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
            site.PasskeyEnabled);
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
