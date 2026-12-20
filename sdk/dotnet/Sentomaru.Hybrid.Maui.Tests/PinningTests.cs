using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Sentomaru.Hybrid;
using Sentomaru.Hybrid.Maui;
using Xunit;

namespace Sentomaru.Hybrid.Maui.Tests;

/// <summary>
/// G14 (#754, .NET/MAUI): host tests (no device, no network beyond loopback). A throwaway lab CA and leaves are made here by .NET;
/// a TLS server on 127.0.0.1 counts the bytes it receives after the handshake. The client is <see cref="SocketsHttpHandler"/> (the
/// host's handler) trusting only the lab CA, with <see cref="SentomaruMauiPinning.Decide"/> as its validation callback, so the decision
/// runs on a real handshake. Not proven: the MAUI platform handlers (<c>AndroidMessageHandler</c>, <c>NSUrlSessionHandler</c>) calling
/// that callback, a MAUI app, a simulator or a device.
/// </summary>
public sealed class PinningTests : IDisposable
{
    private readonly X509Certificate2 _ca;
    private readonly Dictionary<string, X509Certificate2> _leaves = new();
    private static readonly TimeZoneInfo Sp = TimeZoneInfo.FindSystemTimeZoneById("America/Sao_Paulo");
    private static readonly DateTimeOffset Before = new(2027, 1, 15, 12, 0, 0, TimeSpan.Zero);

    public PinningTests()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=sentomaru-g14-maui-test-ca", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        _ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        foreach (var name in new[] { "a", "b", "x" }) _leaves[name] = Leaf(name);
    }

    public void Dispose()
    {
        _ca.Dispose();
        foreach (var leaf in _leaves.Values) leaf.Dispose();
    }

    private X509Certificate2 Leaf(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("lab-pin.test");
        san.AddDnsName("api.lab-pin.test");
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        var serial = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(_ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1), serial);
        using var withKey = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null); // macOS SslStream needs a persisted key
    }

    private string PinOf(string name) => "sha256/" + Convert.ToBase64String(SHA256.HashData(_leaves[name].PublicKey.ExportSubjectPublicKeyInfo()));

    private SentomaruPins Pins(bool includeSubdomains = false, string? expiration = null) => SentomaruPins.FromProfileSection(
        "{\"version\":\"1\",\"expiration\":\"" + (expiration ?? "2027-03-31") + "\",\"domains\":[{\"host\":\"lab-pin.test\",\"includeSubdomains\":" +
        (includeSubdomains ? "true" : "false") + ",\"pins\":[\"" + PinOf("a") + "\"],\"backupPins\":[\"" + PinOf("b") + "\"]}]}");

    /// <summary>A one-connection TLS server on loopback that answers 200 and counts application bytes received.</summary>
    private sealed class Server : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public int BytesReceived;
        public Task Running { get; }

        public Server(X509Certificate2 certificate)
        {
            _listener.Start();
            Running = Task.Run(async () =>
            {
                using var client = await _listener.AcceptTcpClientAsync();
                using var ssl = new SslStream(client.GetStream());
                // The client may refuse the certificate during or after the server's side of the handshake (with TLS 1.3 the
                // server can finish first): then the client closes, and every step here may see an alert, EOF or a broken
                // pipe. That is the client's refusal, not a server failure, so the server never throws: the test asserts on the
                // client's outcome and on the application bytes counted here (none, when the client refused).
                try
                {
                    await ssl.AuthenticateAsServerAsync(certificate);
                    var buffer = new byte[4096];
                    var read = await ssl.ReadAsync(buffer);
                    if (read <= 0) return;
                    Interlocked.Add(ref BytesReceived, read);
                    await ssl.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"u8.ToArray());
                }
                catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException or SocketException or ObjectDisposedException)
                {
                }
            });
        }

        public void Dispose() => _listener.Stop();
    }

    private HttpClient Client(SentomaruPins? pins, int port) => new(new SocketsHttpHandler
    {
        ConnectCallback = async (_, ct) =>
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { _ca },
                RevocationMode = X509RevocationMode.NoCheck,
            },
            RemoteCertificateValidationCallback = (sender, certificate, _, errors) => pins is null
                ? errors == SslPolicyErrors.None
                : SentomaruMauiPinning.Decide(pins, ((SslStream)sender).TargetHostName, certificate, errors, Before, Sp),
        },
    });

    private async Task<(bool ok, int bytes)> Get(string leaf, SentomaruPins? pins, string host = "lab-pin.test")
    {
        using var server = new Server(_leaves[leaf]);
        using var client = Client(pins, server.Port);
        bool ok;
        try { ok = (await client.GetAsync($"https://{host}:{server.Port}/")).IsSuccessStatusCode; }
        catch (HttpRequestException) { ok = false; }
        await server.Running.WaitAsync(TimeSpan.FromSeconds(10));
        return (ok, server.BytesReceived);
    }

    [Fact]
    public async Task ThePinnedLeafAndTheBackupAreAcceptedOnARealHandshake()
    {
        Assert.True((await Get("a", Pins())).ok);
        Assert.True((await Get("b", Pins())).ok);
    }

    [Fact]
    public async Task AValidChainForAKeyNotPinnedIsRefusedWithZeroRequestBytes()
    {
        var (ok, bytes) = await Get("x", Pins());
        Assert.False(ok);
        Assert.Equal(0, bytes);
    }

    [Fact]
    public async Task WithoutThePinsTheSameTrustAcceptsTheUnpinnedKey() => Assert.True((await Get("x", null)).ok);

    [Fact]
    public async Task IncludeSubdomainsPinsASubdomain()
    {
        Assert.False((await Get("x", Pins(includeSubdomains: true), "api.lab-pin.test")).ok);
        Assert.True((await Get("x", Pins(includeSubdomains: false), "api.lab-pin.test")).ok); // not named: platform verdict
    }

    [Fact]
    public void ThePlatformVerdictComesFirstAndAnExpiredPinSetKeepsIt()
    {
        var pins = Pins();
        var a = _leaves["a"];
        Assert.False(SentomaruMauiPinning.Decide(pins, "lab-pin.test", a, SslPolicyErrors.RemoteCertificateChainErrors, Before, Sp));
        Assert.True(SentomaruMauiPinning.Decide(pins, "lab-pin.test", a, SslPolicyErrors.None, Before, Sp));
        Assert.False(SentomaruMauiPinning.Decide(pins, "lab-pin.test", null, SslPolicyErrors.None, Before, Sp));
        var after = new DateTimeOffset(2027, 3, 31, 3, 1, 0, TimeSpan.Zero); // 00:01 in São Paulo
        Assert.True(SentomaruMauiPinning.Decide(pins, "lab-pin.test", _leaves["x"], SslPolicyErrors.None, after, Sp));
        Assert.False(SentomaruMauiPinning.Decide(pins, "lab-pin.test", _leaves["x"], SslPolicyErrors.RemoteCertificateNameMismatch, after, Sp));
    }

    private sealed class Counting : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }

    [Fact]
    public async Task HttpAndATrailingDotToAPinnedHostAreRefusedBeforeTheInnerHandler()
    {
        var inner = new Counting();
        using var client = new HttpClient(new SentomaruPinnedHttpHandler(Pins(expiration: "2020-01-01"), inner));
        var cleartext = await Assert.ThrowsAsync<SentomaruPinningRefusedException>(() => client.GetAsync("http://lab-pin.test/login"));
        Assert.Equal("cleartext", cleartext.Reason);
        Assert.Equal("http to a pinned host was refused; nothing was sent.", cleartext.Message);
        var dot = await Assert.ThrowsAsync<SentomaruPinningRefusedException>(() => client.GetAsync("https://lab-pin.test./login"));
        Assert.Equal("trailing_dot", dot.Reason);
        Assert.Equal(0, inner.Calls);
        await client.GetAsync("http://other.test/");
        Assert.Equal(1, inner.Calls);
    }

    [Fact]
    public void TheHandlerDoesNotFollowRedirectsAndCarriesTheCallback()
    {
        var handler = Assert.IsType<SentomaruPinnedHttpHandler>(SentomaruMauiPinning.CreateHandler(Pins()));
        var inner = Assert.IsType<HttpClientHandler>(handler.InnerHandler);
        Assert.False(inner.AllowAutoRedirect);
        Assert.NotNull(inner.ServerCertificateCustomValidationCallback);
    }
}
