using Sentomaru.Hybrid;
using Sentomaru.Hybrid.Maui.Lab.Core;

namespace Sentomaru.Hybrid.Maui.Lab.Core.Tests;

/// <summary>Valores que parecem segredo: nenhum pode aparecer no log.</summary>
internal static class Secrets
{
    public const string Token = "tok_9f8e7d6c5b4a39281706f5e4d3c2b1a0";
    public const string Attestation = "QVRURVNUQVRJT05DSEFMTEVOR0VCQVNFNjRWQUxVRQ==";
    public const string SignatureValue = "sig1=:MEUCIQDk2m0h7Yw3d1pRz9XvB5nJq8Lc4aTe6UfGhOiKjNl=:";
    public const string Digest = "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
    public const string Session = "9b2e4c1a-77d3-4f10-8a5e-0c6f1d2b3a49";
    public const string KeyId = "a3f1c2d4e5b60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    public static readonly string[] All = { Token, Attestation, SignatureValue, Digest, Session, KeyId };
}

internal sealed class FakeNative : INativeSentomaru
{
    public List<(string Method, IReadOnlyDictionary<string, object?> Args)> Calls { get; } = new();
    public string State { get; set; } = "NotEnrolled";
    public Func<string, SentomaruException?>? Fail { get; set; }

    public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
    {
        Calls.Add((method, args));
        if (Fail?.Invoke(method) is { } error) throw error;
        object? reply = method switch
        {
            "state" => State,
            "enroll" => Enrolled(),
            "rotate" => new Dictionary<string, object?> { ["installationId"] = Secrets.KeyId, ["keyId"] = Secrets.KeyId, ["sessionId"] = Secrets.Session },
            "sign" => new Dictionary<string, object?> { ["Signature"] = Secrets.SignatureValue, ["Signature-Input"] = "sig1=(\"@method\");created=1", ["Content-Digest"] = Secrets.Digest },
            "collectSignals" => new List<object?> { new Dictionary<string, object?>(), new Dictionary<string, object?>() },
            "collectSignalsSnapshot" => Snapshot(),
            "renewSession" => Secrets.Session,
            "reattestationDue" => false,
            "reattest" => new Dictionary<string, object?> { ["outcome"] = "completed" },
            "reattestIfDue" => new Dictionary<string, object?> { ["outcome"] = "notNow", ["reason"] = "not_due", ["retryAfterMs"] = 1000L },
            "sealedLoad" => new byte[] { 1, 2, 3 },
            "sealedString" => "abc",
            _ => null,
        };
        return Task.FromResult(reply);
    }

    private Dictionary<string, object?> Enrolled()
    {
        State = "Enrolled";
        return new Dictionary<string, object?> { ["installationId"] = Secrets.KeyId, ["keyId"] = Secrets.KeyId, ["sessionId"] = Secrets.Session, ["hardwareStatus"] = "Hardware", ["attestationStatus"] = "Verified" };
    }

    private static Dictionary<string, object?> Snapshot() => new()
    {
        ["collectedAt"] = "2026-11-18T10:00:00Z", ["durationMs"] = 12L,
        ["observations"] = new List<object?>
        {
            new Dictionary<string, object?> { ["capabilityId"] = "root_indicated", ["version"] = "1.0.0", ["state"] = "not_detected", ["source"] = "native", ["observedAt"] = "2026-11-18T10:00:00Z", ["data"] = new Dictionary<string, object?>() },
            new Dictionary<string, object?> { ["capabilityId"] = "emulator_detected", ["version"] = "1.0.0", ["state"] = "detected", ["source"] = "native", ["observedAt"] = "2026-11-18T10:00:00Z", ["data"] = new Dictionary<string, object?> { ["reason"] = "qemu" } },
        },
    };

    public IEnumerable<string> Methods => Calls.Select(c => c.Method);
}

internal sealed class FakeHttp : ILabHttp
{
    public sealed record Request(string Url, IReadOnlyDictionary<string, string> Headers, byte[] Body);
    public List<Request> Requests { get; } = new();
    public Func<Request, LabHttpResponse>? Handler { get; set; }

    public Task<LabHttpResponse> PostAsync(string url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken = default)
    {
        var request = new Request(url, new Dictionary<string, string>(headers), body);
        Requests.Add(request);
        if (Handler != null) return Task.FromResult(Handler(request));
        if (url.EndsWith("/integrity/challenges", StringComparison.Ordinal))
            return Task.FromResult(new LabHttpResponse(201, "{\"challengeId\":\"c-1\",\"challenge\":\"" + Secrets.Token + "\",\"attestationChallenge\":\"" + Secrets.Attestation + "\",\"expiresAt\":\"2026-11-18T12:00:00Z\"}"));
        return Task.FromResult(new LabHttpResponse(200, "{}"));
    }
}

internal sealed class ListSink : ILabSink
{
    public List<(string Tag, string Message)> Writes { get; } = new();
    public void Write(string tag, string message) => Writes.Add((tag, message));
}

internal static class Rig
{
    public const string ConfigJson = """
        {"organization":"poc-eval","app":"lab-android","environment":"hml",
         "enrollmentUrl":"https://hml.example/android/integrity/v1/poc-eval/lab-android/hml/installations","allowedHost":"hml.example",
         "challengeUrl":"https://hml.example/android/integrity/challenges","labBase":"https://hml.example/android/lab"}
        """;

    public static (EventLab Lab, FakeNative Native, FakeHttp Http, LabLog Log, ListSink Sink, Func<int> Created) Make(string? configJson = ConfigJson)
    {
        var native = new FakeNative(); var http = new FakeHttp(); var sink = new ListSink(); var log = new LabLog(sink);
        var created = 0;
        var config = configJson == null ? null : LabConfig.Parse(configJson);
        var lab = new EventLab(config, () => { created++; return native; }, http, log);
        return (lab, native, http, log, sink, () => created);
    }
}
