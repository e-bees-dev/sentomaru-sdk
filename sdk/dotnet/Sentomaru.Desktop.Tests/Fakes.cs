using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sentomaru.Hybrid;

namespace Sentomaru.Desktop.Tests;

/// <summary>Software P-256 keys in memory in place of CNG.</summary>
internal sealed class MemoryKeys : IInstallationKeys
{
    public readonly Dictionary<string, ECDsa> All = [];
    public bool HasTpm { get; init; }
    public bool Exists(string alias) => All.ContainsKey(alias);
    public void Generate(string alias, bool requireHardware)
    {
        if (requireHardware && !HasTpm) throw new SentomaruException("KeyUnavailable");
        All.Add(alias, ECDsa.Create(ECCurve.NamedCurves.nistP256));
    }
    public byte[] PublicKey(string alias) => All[alias].ExportSubjectPublicKeyInfo();
    public byte[] Sign(string alias, byte[] data) => All[alias].SignData(data, HashAlgorithmName.SHA256);
    public void Delete(string alias) => All.Remove(alias);
    public KeyProtection Protection(string alias) => HasTpm ? KeyProtection.Tpm : KeyProtection.Software;
}

internal sealed class XorProtector : IStateProtector
{
    public byte[] Protect(byte[] data) => data.Select(b => (byte)(b ^ 0x5a)).ToArray();
    public byte[] Unprotect(byte[] data) => Protect(data);
}

internal sealed class ManualClock : TimeProvider
{
    public DateTimeOffset Now = DateTimeOffset.UnixEpoch.AddYears(55);
    public override DateTimeOffset GetUtcNow() => Now;
}

internal sealed class FakeServer : ISignedTransport
{
    public const string Installation = "11111111-1111-1111-1111-111111111111";
    public readonly List<SignedRequest> Requests = [];
    public readonly Queue<Func<SignedRequest, HttpAnswer>> Script = new();

    public Task<HttpAnswer> SendAsync(SignedRequest request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        return Task.FromResult(Script.Count > 0 ? Script.Dequeue()(request) : Grant(request));
    }

    public static HttpAnswer Grant(SignedRequest request)
    {
        var challenge = request.Headers.Single(h => h.Key == "x-sentomaru-session").Value;
        return new(201, JsonSerializer.Serialize(new { installationId = Installation, keyId = challenge, sessionId = Guid.NewGuid(), hardwareStatus = "unknown", attestationStatus = "notEvaluated" }));
    }
}

internal sealed class Rig : IDisposable
{
    public readonly string Directory = System.IO.Directory.CreateTempSubdirectory("sentomaru-desktop-").FullName;
    public readonly MemoryKeys Keys = new();
    public readonly FakeServer Server = new();
    public readonly ManualClock Clock = new();
    public readonly DesktopConfig Config = new("org-a", "app-a", "hml", ["consumer.example"], "https://consumer.example/enroll", "https://consumer.example/renew");

    public DesktopClient Client() => new(Config, Keys, new InstallationStore(Directory, Config.Identity, new XorProtector()), Server, Clock);

    public EnrollmentChallenge Challenge() => new(Guid.NewGuid().ToString(), Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        Clock.Now.AddSeconds(120).ToUnixTimeMilliseconds(), "");

    public static string Body(SignedRequest request) => Encoding.UTF8.GetString(request.Body);
    public void Dispose() => System.IO.Directory.Delete(Directory, recursive: true);
}
