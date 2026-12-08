using System.Net.Http.Headers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentomaru.AspNetCore;

/// <summary>
/// 4.28.0 (#587): fail-open relay that forwards browser CSP reports to <c>POST /v1/{org}/{app}/{env}/web/csp-reports</c>
/// for the scope owning the browser <c>Origin</c>, with bounded concurrency, per-minute budget, short timeout and zero body logging.
/// </summary>
public interface ISentomaruCspReportRelay
{
    Task<string> RelayAsync(string? origin, ReadOnlyMemory<byte> rawBody, string? contentType, CancellationToken cancellationToken = default);
    Task<string> RelayByRouteKeyAsync(string? routeKey, ReadOnlyMemory<byte> rawBody, string? contentType, CancellationToken cancellationToken = default);
}

internal sealed class SentomaruCspReportRelay : ISentomaruCspReportRelay, IDisposable
{
    private readonly ISentomaruSiteRouter _router;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IOptionsMonitor<SentomaruWebSitesOptions> _optionsMonitor;
    private readonly ISentomaruTelemetrySink _telemetry;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<SentomaruCspReportRelay> _logger;
    private readonly SemaphoreSlim _slots;
    private readonly object _budgetGate = new();
    private readonly Dictionary<string, (long Minute, int Count)> _budgets = new(StringComparer.OrdinalIgnoreCase);

    public SentomaruCspReportRelay(
        ISentomaruSiteRouter router,
        IHttpClientFactory httpClientFactory,
        IOptionsMonitor<SentomaruWebSitesOptions> optionsMonitor,
        ISentomaruTelemetrySink telemetry,
        TimeProvider timeProvider,
        ILogger<SentomaruCspReportRelay> logger)
    {
        _router = router;
        _httpClientFactory = httpClientFactory;
        _optionsMonitor = optionsMonitor;
        _telemetry = telemetry;
        _timeProvider = timeProvider;
        _logger = logger;
        _slots = new SemaphoreSlim(Math.Max(1, optionsMonitor.CurrentValue.CspMaxConcurrency));
    }

    public Task<string> RelayAsync(string? origin, ReadOnlyMemory<byte> rawBody, string? contentType, CancellationToken cancellationToken = default) =>
        RelaySiteAsync(_router.ResolveByOrigin(origin), rawBody, contentType, cancellationToken);

    public Task<string> RelayByRouteKeyAsync(string? routeKey, ReadOnlyMemory<byte> rawBody, string? contentType, CancellationToken cancellationToken = default) =>
        RelaySiteAsync(_router.ResolveByRouteKey(routeKey), rawBody, contentType, cancellationToken);

    private async Task<string> RelaySiteAsync(SentomaruResolvedSite? site, ReadOnlyMemory<byte> rawBody, string? contentType, CancellationToken cancellationToken)
    {
        if (site is not { CspRelayEnabled: true })
            return "disabled";

        var cfg = _optionsMonitor.CurrentValue;
        var maxBytes = Math.Clamp(cfg.CspMaxBodyBytes, 1024, 262_144);
        if (rawBody.Length == 0 || rawBody.Length > maxBytes)
        {
            _telemetry.OnCspRelay("too_large", site.App);
            return "too_large";
        }

        if (!TryAcquireBudget(site.App, Math.Max(1, cfg.CspMaxPerMinutePerSite)))
        {
            _telemetry.OnCspRelay("dropped", site.App);
            return "dropped";
        }

        if (!_slots.Wait(0))
        {
            _telemetry.OnCspRelay("concurrency_limit", site.App);
            return "concurrency_limit";
        }

        try
        {
            var timeoutMs = Math.Clamp(cfg.CspRelayTimeoutMilliseconds, 100, 15_000);
            using var timeout = new CancellationTokenSource(timeoutMs);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);

            var path = $"v1/{Uri.EscapeDataString(site.Organization)}/{Uri.EscapeDataString(site.App)}/{Uri.EscapeDataString(site.Environment)}/web/csp-reports";
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new ReadOnlyMemoryContent(rawBody),
            };
            var mediaType = TrySupportedContentType(contentType) ?? "application/csp-report";
            request.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", site.CspWorkloadToken);

            var http = _httpClientFactory.CreateClient(SentomaruSiteRouter.HttpClientName);
            if (cfg.BaseAddress is not null && http.BaseAddress is null)
                http.BaseAddress = cfg.BaseAddress;

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);
            var outcome = response.IsSuccessStatusCode ? "200" : "http_error";
            _telemetry.OnCspRelay(outcome, site.App);
            if (!response.IsSuccessStatusCode)
                _logger.LogDebug("Sentomaru CSP relay answered {StatusCode} for {App}.", (int)response.StatusCode, site.App);
            return outcome;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            _telemetry.OnCspRelay("timeout", site.App);
            return "timeout";
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _telemetry.OnCspRelay("error", site.App);
            _logger.LogDebug("Sentomaru CSP relay failed ({ExceptionType}) for {App}.", ex.GetType().Name, site.App);
            return "error";
        }
        finally
        {
            _slots.Release();
        }
    }

    private bool TryAcquireBudget(string app, int maxPerMinute)
    {
        var minute = _timeProvider.GetUtcNow().ToUnixTimeSeconds() / 60;
        lock (_budgetGate)
        {
            if (_budgets.TryGetValue(app, out var current) && current.Minute == minute)
            {
                if (current.Count >= maxPerMinute) return false;
                _budgets[app] = (minute, current.Count + 1);
                return true;
            }
            _budgets[app] = (minute, 1);
            return true;
        }
    }

    internal static string? TrySupportedContentType(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var semi = raw.IndexOf(';');
        var media = (semi >= 0 ? raw[..semi] : raw).Trim().ToLowerInvariant();
        return media is "application/csp-report" or "application/reports+json" or "application/json"
            ? media
            : null;
    }

    public void Dispose() => _slots.Dispose();
}

/// <summary>
/// 4.28.0 (#587): minimal API endpoint extension for plug-and-play browser CSP report relaying.
/// </summary>
public static class SentomaruEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps a browser CSP report endpoint (default <c>/csp-report</c>) that forwards reports to Sentomaru.
    /// When <paramref name="routeKeyParameter"/> is set (e.g. <c>"siteKey"</c> for <c>"/api/security/csp-report/{siteKey}"</c>),
    /// selects the site by <see cref="SentomaruWebSiteOptions.RouteKey"/>; otherwise selects by <c>Origin</c> (with <c>Referer</c> fallback).
    /// Returns <c>204 No Content</c> by default, or strict <c>404</c>/<c>413</c>/<c>415</c> when <see cref="SentomaruWebSitesOptions.CspStrictStatusCodes"/> is true.
    /// </summary>
    public static IEndpointConventionBuilder MapSentomaruCspRelay(
        this IEndpointRouteBuilder endpoints,
        string pattern = "/csp-report",
        string? routeKeyParameter = null)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return endpoints.MapPost(pattern, async (
            HttpContext httpContext,
            ISentomaruSiteRouter router,
            ISentomaruCspReportRelay relay,
            IOptionsMonitor<SentomaruWebSitesOptions> options,
            CancellationToken ct) =>
        {
            var cfg = options.CurrentValue;
            var strict = cfg.CspStrictStatusCodes;

            if (strict && SentomaruCspReportRelay.TrySupportedContentType(httpContext.Request.ContentType) is null)
                return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

            string? routeKey = null;
            string origin = "";
            if (!string.IsNullOrWhiteSpace(routeKeyParameter))
            {
                routeKey = httpContext.Request.RouteValues[routeKeyParameter]?.ToString();
                if (strict && router.ResolveByRouteKey(routeKey) is not { CspRelayEnabled: true })
                    return Results.NotFound();
            }
            else
            {
                origin = httpContext.Request.Headers.Origin.ToString();
                if (string.IsNullOrWhiteSpace(origin))
                    origin = SentomaruSiteRouter.NormalizeOrigin(httpContext.Request.Headers.Referer.ToString()) ?? "";
                if (strict && router.ResolveByOrigin(origin) is not { CspRelayEnabled: true })
                    return Results.NotFound();
            }

            var maxBytes = Math.Clamp(cfg.CspMaxBodyBytes, 1024, 262_144);
            if (httpContext.Request.ContentLength is { } len && len > maxBytes)
                return strict ? Results.StatusCode(StatusCodes.Status413PayloadTooLarge) : Results.NoContent();

            using var buffer = new MemoryStream();
            var chunk = new byte[4096];
            int read;
            while ((read = await httpContext.Request.Body.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > maxBytes)
                    return strict ? Results.StatusCode(StatusCodes.Status413PayloadTooLarge) : Results.NoContent();
                buffer.Write(chunk, 0, read);
            }

            if (buffer.Length > 0)
            {
                if (!string.IsNullOrWhiteSpace(routeKeyParameter))
                    await relay.RelayByRouteKeyAsync(routeKey, buffer.ToArray(), httpContext.Request.ContentType, ct).ConfigureAwait(false);
                else
                    await relay.RelayAsync(origin, buffer.ToArray(), httpContext.Request.ContentType, ct).ConfigureAwait(false);
            }

            return Results.NoContent();
        });
    }
}
