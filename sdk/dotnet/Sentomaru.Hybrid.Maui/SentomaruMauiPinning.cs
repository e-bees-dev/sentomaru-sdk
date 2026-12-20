using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Sentomaru.Hybrid.Maui;

/// <summary>
/// G14 (#754, .NET/MAUI): the <c>network-pinning</c> section (<see cref="SentomaruPins"/>, shared with the Unity package) on the
/// app's <see cref="HttpClient"/>. On MAUI, <see cref="HttpClientHandler"/> is the platform handler (Android's
/// <c>AndroidMessageHandler</c>, iOS's <c>NSUrlSessionHandler</c>), and both call
/// <see cref="HttpClientHandler.ServerCertificateCustomValidationCallback"/> with the platform's own verdict on chain and name:
/// <code>
/// var pins = SentomaruPins.FromProfileSection(networkPinningSectionJson);
/// var http = new HttpClient(SentomaruMauiPinning.CreateHandler(pins));
/// </code>
/// For a host the section names:
/// <list type="bullet">
/// <item>always (also after the expiration), <c>http</c> and a trailing dot throw <see cref="SentomaruPinningRefusedException"/>
/// before the inner handler runs (nothing is connected);</item>
/// <item>while the pin-set is active, the certificate is accepted only when the platform found no error AND the leaf's
/// <c>SubjectPublicKeyInfo</c> is in <c>pins</c> or <c>backupPins</c> (as the Android and iOS layers: system trust, then the pin);</item>
/// <item>redirects are not followed automatically (<c>AllowAutoRedirect = false</c>): a hop to <c>http</c> would otherwise skip the
/// refusal; the app follows a redirect by sending the new request through the same client.</item>
/// </list>
/// Any other host keeps the platform's verdict. Never reaches a WebView (a MAUI <c>WebView</c> or <c>BlazorWebView</c> loads with
/// the platform's web engine, outside every <see cref="HttpClient"/>).
/// </summary>
public static class SentomaruMauiPinning
{
    /// <summary>The pinned client handler: <see cref="SentomaruPinnedHttpHandler"/> over a <see cref="HttpClientHandler"/> with the
    /// validation callback and no automatic redirect.</summary>
    public static HttpMessageHandler CreateHandler(SentomaruPins pins)
    {
        ArgumentNullException.ThrowIfNull(pins);
        var inner = new HttpClientHandler { AllowAutoRedirect = false, ServerCertificateCustomValidationCallback = ValidationCallback(pins) };
        return new SentomaruPinnedHttpHandler(pins, inner);
    }

    /// <summary>For <see cref="HttpClientHandler.ServerCertificateCustomValidationCallback"/> of a handler the app builds itself.</summary>
    public static Func<HttpRequestMessage, X509Certificate2?, X509Chain?, SslPolicyErrors, bool> ValidationCallback(SentomaruPins pins)
    {
        ArgumentNullException.ThrowIfNull(pins);
        return (request, certificate, _, errors) => Decide(pins, request.RequestUri?.Host, certificate, errors, DateTimeOffset.UtcNow, TimeZoneInfo.Local);
    }

    /// <summary>The decision itself: <paramref name="errors"/> is the platform's verdict. An unpinned host, or an expired pin-set,
    /// keeps that verdict (fail open after the expiration, as Android); a pinned host also needs its key.</summary>
    public static bool Decide(SentomaruPins pins, string? host, X509Certificate? certificate, SslPolicyErrors errors, DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(pins);
        if (host is null || pins.DomainFor(host) is null || !pins.IsActive(now, zone)) return errors == SslPolicyErrors.None;
        if (errors != SslPolicyErrors.None || certificate is null) return false;
        return pins.AcceptsLeaf(host, certificate.GetRawCertData());
    }
}

/// <summary>G14 (#754): refuses <c>http</c> and a trailing dot to a pinned host (<see cref="SentomaruPinningRefusedException"/>) before
/// the inner handler sees the request.</summary>
public sealed class SentomaruPinnedHttpHandler : DelegatingHandler
{
    private readonly SentomaruPins _pins;

    public SentomaruPinnedHttpHandler(SentomaruPins pins, HttpMessageHandler inner) : base(inner)
    {
        _pins = pins ?? throw new ArgumentNullException(nameof(pins));
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri is { } uri && _pins.Refusal(uri) is { } refused) throw refused;
        return base.SendAsync(request, cancellationToken);
    }
}
