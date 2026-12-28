using System.Text.Json;
using Sentomaru.Hybrid;
using Sentomaru.Hybrid.Maui;
using Xunit;

namespace Sentomaru.Hybrid.Maui.Tests;

/// <summary>
/// D-22 H-1 (spec 2026-11-17-sentomaru-d22-maui-camada-nativa.md, section 3.1): <see cref="AndroidNativeSentomaru"/>
/// against a fake transport shaped like `SentomaruTextBridge.call`, driven by contracts/sdk/hybrid-bridge-v1.json and
/// hybrid-bridge-v1-vectors.json — the same contract ContractTests drives the facade with, one layer lower. No real
/// Android binding, AAR or device is involved: the fake transport is the only seam this round needs.
/// </summary>
public class AndroidNativeSentomaruTests
{
    private sealed record Method(string Name, string[] Args, string Reply);

    private static readonly Method[] Methods = LoadContract("methods").Concat(LoadContract("androidExtensions")).ToArray();
    private static readonly JsonElement Vectors = LoadVectors();

    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "contracts/sdk/hybrid-bridge-v1.json"))) dir = Path.GetDirectoryName(dir);
        return dir ?? throw new DirectoryNotFoundException("contracts/sdk/hybrid-bridge-v1.json not found above " + AppContext.BaseDirectory);
    }

    private static Method[] LoadContract(string list)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "contracts/sdk/hybrid-bridge-v1.json")));
        return doc.RootElement.GetProperty(list).EnumerateArray().Select(m => new Method(
            m.GetProperty("name").GetString()!, m.GetProperty("args").EnumerateArray().Select(a => a.GetString()!).ToArray(),
            m.GetProperty("reply").GetString()!)).ToArray();
    }

    private static JsonElement LoadVectors() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "contracts/sdk/hybrid-bridge-v1-vectors.json"))).RootElement.Clone();

    // Same sample as ContractTests: a value for every argument name, so each method is driven from the contract alone.
    private static readonly Dictionary<string, object?> Sample = new()
    {
        ["organization"] = "org", ["app"] = "app", ["environment"] = "hml", ["enrollmentUrl"] = "https://api.example.test/enroll",
        ["allowedHosts"] = new List<string> { "api.example.test" }, ["rotationGracePeriodDays"] = 3, ["playIntegrityCloudProjectNumber"] = 1L,
        ["renewalUrl"] = "https://api.example.test/renew", ["reattestationChallengeUrl"] = "https://api.example.test/c",
        ["reattestationSubmitUrl"] = "https://api.example.test/s", ["reattestationMinIntervalSeconds"] = 60, ["challenge"] = "ch",
        ["strongBox"] = true, ["requiresHardware"] = false, ["method"] = "POST", ["targetUri"] = "https://api.example.test/x", ["operation"] = "op",
        ["body"] = new byte[] { 1, 2, 3 }, ["optional"] = new Dictionary<string, string> { ["a"] = "b" }, ["rasp"] = true,
        ["expectedSignerDigests"] = new List<string> { new string('a', 64) }, ["allowPlainFallback"] = false, ["plainStringsKey"] = "k", ["key"] = "asset", ["expectedSessionId"] = "sess-1",
        ["secure"] = false, ["json"] = "{}", ["publicKey"] = new byte[] { 0, 255, 16 },
        ["session"] = true, ["screen"] = true, ["nativeHook"] = true, ["virtualized"] = true,
        ["operationId"] = "op-1", ["reason"] = "Confirmar", ["cancelLabel"] = "Cancelar", ["biometricOnly"] = true,
        ["summary"] = new Dictionary<string, string> { ["kind"] = "operation_approval", ["action"] = "approve", ["subject"] = "x" },
        ["texts"] = new Dictionary<string, object?> { ["title"] = "T" }, ["permit"] = "{}", ["operationDigest"] = new byte[32],
        ["seals"] = new List<IReadOnlyDictionary<string, object?>> { new Dictionary<string, object?> { ["seq"] = 0L } },
        ["deviceThreat"] = new Dictionary<string, object?> { ["riskyAccessibilityPackages"] = new[] { "com.example.tool" }, ["knownInputMethodPackages"] = new[] { "com.example.ime" } },
    };

    private static Dictionary<string, object?> ArgsFor(Method m) => m.Args.ToDictionary(a => a, a => Sample[a]);

    private static string ReplyJsonFor(string reply) => reply switch
    {
        "void" => """{"value":null}""",
        "string" => """{"value":"s"}""",
        "string?" => """{"value":null}""",
        "map" => """{"value":{}}""",
        "list" => """{"value":[]}""",
        "bool" => """{"value":true}""",
        "bytes" => """{"value":"AQID"}""",
        _ => throw new ArgumentException(reply),
    };

    [Fact]
    public async Task EveryContractMethodSendsExactlyItsOwnArgumentsAsJsonOverTheTransport()
    {
        foreach (var m in Methods)
        {
            string? sentMethod = null;
            string? sentArgsJson = null;
            var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) =>
            {
                sentMethod = method;
                sentArgsJson = argsJson;
                Assert.Equal(35_000, timeoutMs);
                return ReplyJsonFor(m.Reply);
            });
            await native.CallAsync(m.Name, ArgsFor(m));
            Assert.Equal(m.Name, sentMethod);
            var parsed = JsonDocument.Parse(sentArgsJson!).RootElement;
            Assert.Equal(JsonValueKind.Object, parsed.ValueKind);
            var keys = parsed.EnumerateObject().Select(p => p.Name).OrderBy(k => k, StringComparer.Ordinal);
            Assert.Equal(m.Args.OrderBy(a => a, StringComparer.Ordinal), keys);
        }
    }

    // Plano 44: deviceThreat crosses the text channel as the nested map the Android core decodes (SentomaruBridge.deviceThreatOptions).
    [Fact]
    public async Task DeviceThreatCrossesAsANestedJsonMapOfStringLists()
    {
        string? sentArgsJson = null;
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => { sentArgsJson = argsJson; return """{"value":{}}"""; });
        await new SentomaruSdk(native).CollectSignalsSnapshotAsync(session: true, screen: false,
            deviceThreat: new DeviceThreatSignals(new[] { "com.example.tool" }, Array.Empty<string>()));
        var parsed = JsonDocument.Parse(sentArgsJson!).RootElement;
        Assert.True(parsed.GetProperty("session").GetBoolean());
        Assert.False(parsed.GetProperty("screen").GetBoolean());
        var threat = parsed.GetProperty("deviceThreat");
        Assert.Equal("com.example.tool", threat.GetProperty("riskyAccessibilityPackages")[0].GetString());
        Assert.Equal(0, threat.GetProperty("knownInputMethodPackages").GetArrayLength());
    }

    [Fact]
    public async Task ABodyArgumentCrossesAsTheVectorsCanonicalBase64()
    {
        var count = 0;
        foreach (var vector in Vectors.GetProperty("bytes").EnumerateArray())
        {
            count++;
            var bytes = Convert.FromHexString(vector.GetProperty("hex").GetString()!);
            var base64 = vector.GetProperty("base64").GetString();

            string? sentArgsJson = null;
            var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => { sentArgsJson = argsJson; return """{"value":{}}"""; });
            await native.SignWithBody(bytes);
            var body = JsonDocument.Parse(sentArgsJson!).RootElement.GetProperty("body").GetString();
            Assert.Equal(base64, body);
        }
        Assert.True(count >= 5);
    }

    [Fact]
    public async Task ASealedLoadReplyOfTheVectorsCanonicalBase64ComesBackAsTheOriginalBytes()
    {
        var count = 0;
        foreach (var vector in Vectors.GetProperty("bytes").EnumerateArray())
        {
            count++;
            var bytes = Convert.FromHexString(vector.GetProperty("hex").GetString()!);
            var base64 = vector.GetProperty("base64").GetString();
            var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => JsonSerializer.Serialize(new { value = base64 }));
            var loaded = await native.CallAsync("sealedLoad", new Dictionary<string, object?> { ["key"] = "k" });
            Assert.Equal(bytes, Assert.IsType<byte[]>(loaded));
        }
        Assert.True(count >= 5);
    }

    [Fact]
    public async Task ASealedLoadReplyOfTheVectorsNonCanonicalBase64IsAChannelError()
    {
        var count = 0;
        foreach (var vector in Vectors.GetProperty("bytesRejected").EnumerateArray())
        {
            count++;
            var base64 = vector.GetProperty("base64").GetString();
            var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => JsonSerializer.Serialize(new { value = base64 }));
            var error = await Assert.ThrowsAsync<SentomaruException>(() => native.CallAsync("sealedLoad", new Dictionary<string, object?> { ["key"] = "k" }));
            Assert.Equal("ChannelError", error.Code);
        }
        Assert.True(count >= 10);
    }

    [Fact]
    public async Task AnEmptyCodeIsAChannelError()
    {
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => """{"code":"","message":"x"}""");
        var error = await Assert.ThrowsAsync<SentomaruException>(() => native.CallAsync("state", new Dictionary<string, object?>()));
        Assert.Equal("ChannelError", error.Code);
    }

    [Fact]
    public async Task ATimeoutReplyIsAChannelError()
    {
        // The exact reply SentomaruTextBridge.call returns past its own timeoutMs (TextBridge.kt: DEFAULT_TIMEOUT_MS).
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => """{"code":"ChannelError","message":"timeout"}""");
        var error = await Assert.ThrowsAsync<SentomaruException>(() => native.CallAsync("state", new Dictionary<string, object?>()));
        Assert.Equal("ChannelError", error.Code);
        Assert.Equal("timeout", error.Message);
    }

    [Fact]
    public async Task AValueAndACodeTogetherIsAChannelError()
    {
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) => """{"value":"s","code":"NotInitialized"}""");
        var error = await Assert.ThrowsAsync<SentomaruException>(() => native.CallAsync("state", new Dictionary<string, object?>()));
        Assert.Equal("ChannelError", error.Code);
    }

    [Fact]
    public void TheCallRunsOffTheCallingThreadNeverBlockingItsCaller()
    {
        var sawDifferentThread = false;
        var callerThread = Environment.CurrentManagedThreadId;
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) =>
        {
            sawDifferentThread = Environment.CurrentManagedThreadId != callerThread;
            return """{"value":"s"}""";
        });
        // The caller stays blocked until the call ends: with an await, the pool could hand the freed caller thread to the
        // delegate (same id, a false failure). Blocked, the delegate can only run elsewhere, unless the adapter ran it inline.
        var call = native.CallAsync("state", new Dictionary<string, object?>());
#pragma warning disable xUnit1031 // on purpose: the blocked caller is what makes the thread check deterministic
        Assert.True(call.Wait(TimeSpan.FromSeconds(10)));
#pragma warning restore xUnit1031
        Assert.True(sawDifferentThread);
    }

    [Fact]
    public async Task ATransportFailureIsNotWrappedByTheAdapterItself()
    {
        // The real binding's `check(!onMainThread())` throws IllegalStateException uncaught (spec A4, "falha alto"):
        // this adapter must not swallow or recode that failure into a SentomaruException. SentomaruSdk's own
        // catch-all (already tested in ContractTests) is a separate, outer layer — not this one.
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) =>
            throw new InvalidOperationException("SentomaruTextBridge.call must not run on the main thread"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => native.CallAsync("state", new Dictionary<string, object?>()));
    }

    [Fact]
    public async Task CancellingOnlyStopsWaitingTheInFlightTransportCallIsNotCancelled()
    {
        var started = new SemaphoreSlim(0);
        var release = new SemaphoreSlim(0);
        var ranToCompletion = false;
        var native = new AndroidNativeSentomaru((method, argsJson, timeoutMs) =>
        {
            started.Release();
            release.Wait(TimeSpan.FromSeconds(5));
            ranToCompletion = true;
            return """{"value":"s"}""";
        });
        using var cts = new CancellationTokenSource();
        var call = native.CallAsync("state", new Dictionary<string, object?>(), cts.Token);
        Assert.True(started.Wait(TimeSpan.FromSeconds(5)));
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        release.Release();
        // Give the transport's own thread a moment to finish; it was never aborted by the cancellation above.
        for (var i = 0; i < 50 && !ranToCompletion; i++) await Task.Delay(20);
        Assert.True(ranToCompletion);
    }

    /// <summary>
    /// w202 G12: the native debugger_attached signal (JDWP) reaches a MAUI app through this adapter. Each reply of the vectors (what the
    /// Kotlin detector and bridge core produce) goes through the fake `SentomaruTextBridge.call`, and the typed detail is the stated one.
    /// </summary>
    [Fact]
    public async Task TheNativeDebuggerAttachedSignalReachesTheMauiFacadeTyped()
    {
        var count = 0;
        foreach (var vector in Vectors.GetProperty("debuggerAttached").EnumerateArray())
        {
            count++;
            string? method = null, sent = null;
            var native = new AndroidNativeSentomaru((m, argsJson, timeoutMs) =>
            {
                method = m;
                sent = argsJson;
                return "{\"value\":" + vector.GetProperty("reply").GetRawText() + "}";
            });
            var reply = await new SentomaruSdk(native).CollectSignalsSnapshotAsync(rasp: true);
            Assert.Equal("collectSignalsSnapshot", method);
            using (var args = JsonDocument.Parse(sent!)) Assert.True(args.RootElement.GetProperty("rasp").GetBoolean());
            var detail = SignalsReader.ReadDebuggerAttached(SignalsReader.ReadSnapshot(reply).Find("debugger_attached")!);
            var expect = vector.GetProperty("expect");
            Assert.Equal(Bool(expect.GetProperty("jdwpConnected")), detail!.JdwpConnected);
            Assert.Equal(Bool(expect.GetProperty("jdwpWaiting")), detail.JdwpWaiting);
        }
        Assert.True(count >= 7);
    }

    private static bool? Bool(JsonElement e) => e.ValueKind == JsonValueKind.Null ? null : e.GetBoolean();

    [Fact]
    public void TheFakeTransportCoversEveryReplyShapeTheFacadeKnows()
        => Assert.All(Methods, m => Assert.Contains(m.Reply, new[] { "void", "string", "string?", "map", "list", "bool", "bytes" }));
}

/// <summary>Test-only convenience: `sign` with a fixed shape, just enough to drive the `body` Base64 vectors.</summary>
file static class AndroidNativeSentomaruExtensions
{
    public static Task<object?> SignWithBody(this AndroidNativeSentomaru native, byte[] body) =>
        native.CallAsync("sign", new Dictionary<string, object?>
        {
            ["method"] = "GET", ["targetUri"] = "https://api.example.test/x", ["operation"] = "op", ["body"] = body, ["optional"] = null,
        });
}
