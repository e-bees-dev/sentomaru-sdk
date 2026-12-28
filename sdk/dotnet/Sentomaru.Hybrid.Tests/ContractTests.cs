using System.Reflection;
using System.Text.Json;
using Sentomaru.Hybrid;
using Xunit;

namespace Sentomaru.Hybrid.Tests;

/// <summary>D-22c: the C# facade against contracts/sdk/hybrid-bridge-v1.json, the same checks as the Capacitor/Cordova/React Native layers.</summary>
public class ContractTests
{
    private sealed record Method(string Name, string[] Args, string Reply);

    // hybrid-bridge-v1 1.1 (w221-5): the facade has the `methods` and the `androidExtensions` of the contract, nothing else.
    private static readonly Method[] Methods = LoadContract("methods").Concat(LoadContract("androidExtensions")).ToArray();

    private static Method[] LoadContract(string list)
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "contracts/sdk/hybrid-bridge-v1.json"))) dir = Path.GetDirectoryName(dir);
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir!, "contracts/sdk/hybrid-bridge-v1.json")));
        return doc.RootElement.GetProperty(list).EnumerateArray().Select(m => new Method(
            m.GetProperty("name").GetString()!, m.GetProperty("args").EnumerateArray().Select(a => a.GetString()!).ToArray(),
            m.GetProperty("reply").GetString()!)).ToArray();
    }

    private sealed class Fake : INativeSentomaru
    {
        public List<(string Method, IReadOnlyDictionary<string, object?> Args)> Calls { get; } = new();
        public Func<string, object?> Reply { get; set; } = _ => null;
        public Exception? Throw { get; set; }
        public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken ct = default)
        {
            Calls.Add((method, args));
            return Throw is null ? Task.FromResult(Reply(method)) : Task.FromException<object?>(Throw);
        }
    }

    // A value for every argument name, so each facade method is driven from the contract alone.
    private static readonly Dictionary<string, object?> Sample = new()
    {
        ["organization"] = "org", ["app"] = "app", ["environment"] = "hml", ["enrollmentUrl"] = "https://api.example.test/enroll",
        ["allowedHosts"] = new List<string> { "api.example.test" }, ["rotationGracePeriodDays"] = 3, ["playIntegrityCloudProjectNumber"] = 1L,
        ["renewalUrl"] = "https://api.example.test/renew", ["reattestationChallengeUrl"] = "https://api.example.test/c",
        ["reattestationSubmitUrl"] = "https://api.example.test/s", ["reattestationMinIntervalSeconds"] = 60, ["challenge"] = new EnrollmentChallenge("id", "tok", 1_800_000_000_000, "YQ=="),
        ["strongBox"] = true, ["requiresHardware"] = false, ["method"] = "POST", ["targetUri"] = "https://api.example.test/x", ["operation"] = "op",
        ["body"] = new byte[] { 1, 2, 3 }, ["optional"] = new Dictionary<string, string> { ["a"] = "b" }, ["rasp"] = true,
        ["expectedSignerDigests"] = new List<string> { new string('a', 64) }, ["allowPlainFallback"] = false, ["plainStringsKey"] = "k", ["key"] = "asset",
        ["expectedSessionId"] = "sess-1",
        ["secure"] = false, ["json"] = "{}", ["publicKey"] = new byte[] { 0, 255, 16 },
        ["operationId"] = "op-1", ["reason"] = "Confirmar", ["cancelLabel"] = "Cancelar", ["biometricOnly"] = true,
        ["summary"] = new Dictionary<string, string> { ["kind"] = "operation_approval", ["action"] = "approve", ["subject"] = "x" },
        ["texts"] = new Dictionary<string, object?> { ["title"] = "T" }, ["permit"] = "{}", ["operationDigest"] = new byte[32],
        ["seals"] = new List<IReadOnlyDictionary<string, object?>> { new Dictionary<string, object?> { ["seq"] = 0L } },
        ["session"] = true, ["screen"] = true, ["nativeHook"] = true, ["virtualized"] = true, ["deviceThreat"] = new DeviceThreatSignals(new[] { "com.example.tool" }, new[] { "com.example.ime" }),
    };

    // `screen` is a bool for collectSignalsSnapshot and the screen id for markScreen/unmarkScreen (plano 44).
    private static object? SampleFor(string method, string arg) => arg == "screen" && method.EndsWith("Screen", StringComparison.Ordinal) ? "checkout" : Sample[arg];

    private static object? ReplyFor(string reply) => reply switch
    {
        "string" => "s", "string?" => null, "map" => new Dictionary<string, object?>(), "list" => new List<object?>(), "bool" => true,
        "bytes" => new byte[] { 1, 2, 3 }, _ => null,
    };

    private static MethodInfo FacadeMethod(string contractName)
    {
        var name = char.ToUpperInvariant(contractName[0]) + contractName[1..] + "Async";
        // The contract is the overload with the most parameters (an older signature may stay beside it for source compatibility).
        return typeof(SentomaruSdk).GetMethods().Where(m => m.Name == name).OrderByDescending(m => m.GetParameters().Length).FirstOrDefault()
            ?? throw new Xunit.Sdk.XunitException($"missing facade method {name}");
    }

    [Fact]
    public void TheFacadeHasExactlyTheMethodsOfTheContract()
    {
        var facade = typeof(SentomaruSdk).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Select(m => m.Name).Distinct().OrderBy(n => n, StringComparer.Ordinal).ToArray();
        var contract = Methods.Select(m => char.ToUpperInvariant(m.Name[0]) + m.Name[1..] + "Async").OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(contract, facade);
    }

    [Fact]
    public void EachMethodTakesExactlyTheContractArgumentsInOrderAndNothingElseRequired()
    {
        foreach (var m in Methods)
        {
            var parameters = FacadeMethod(m.Name).GetParameters().Where(p => p.ParameterType != typeof(CancellationToken)).Select(p => p.Name!).ToArray();
            Assert.Equal(m.Args, parameters);
        }
    }

    [Fact]
    public async Task EachMethodCallsTheNativeEntryWithItsOwnNameAndExactlyTheContractArguments()
    {
        foreach (var m in Methods)
        {
            var fake = new Fake { Reply = _ => ReplyFor(m.Reply) };
            var sdk = new SentomaruSdk(fake);
            var info = FacadeMethod(m.Name);
            var values = info.GetParameters().Select(p => p.ParameterType == typeof(CancellationToken) ? (object?)CancellationToken.None : SampleFor(m.Name, p.Name!)).ToArray();
            await (Task)info.Invoke(sdk, values)!;
            Assert.Single(fake.Calls);
            Assert.Equal(m.Name, fake.Calls[0].Method);
            Assert.Equal(m.Args.OrderBy(a => a, StringComparer.Ordinal), fake.Calls[0].Args.Keys.OrderBy(a => a, StringComparer.Ordinal));
        }
    }

    [Fact]
    public async Task RenewSessionPassesTheExpectedSessionAndStaysCallableWithoutIt()
    {
        var fake = new Fake { Reply = _ => "sess-2" };
        var sdk = new SentomaruSdk(fake);
        Assert.Equal("sess-2", await sdk.RenewSessionAsync("sess-1"));
        Assert.Equal("sess-1", fake.Calls[0].Args["expectedSessionId"]);
        Assert.Equal("sess-2", await sdk.RenewSessionAsync());
        Assert.Null(fake.Calls[1].Args["expectedSessionId"]);
        // The previous shapes still compile and behave: a positional CancellationToken, and one given by name.
        Assert.Equal("sess-2", await sdk.RenewSessionAsync(CancellationToken.None));
        Assert.Null(fake.Calls[2].Args["expectedSessionId"]);
        Assert.Equal("sess-2", await sdk.RenewSessionAsync(cancellationToken: CancellationToken.None));
        Assert.Null(fake.Calls[3].Args["expectedSessionId"]);
        Assert.Equal("sess-2", await sdk.RenewSessionAsync("sess-1", CancellationToken.None));
        Assert.Equal("sess-1", fake.Calls[4].Args["expectedSessionId"]);
    }

    // Plano 44: screen marks and the signed malware list; the key goes as bytes (the text channel makes it canonical Base64).
    [Fact]
    public async Task MarkScreenUnmarkScreenAndUpdateMalwareListPassTheirArguments()
    {
        var fake = new Fake();
        var sdk = new SentomaruSdk(fake);
        await sdk.MarkScreenAsync("checkout");
        await sdk.MarkScreenAsync("cart", false);
        await sdk.UnmarkScreenAsync("checkout");
        await sdk.UpdateMalwareListAsync("{\"v\":1}", new byte[] { 0, 255, 16 });
        Assert.Equal(new[] { "markScreen", "markScreen", "unmarkScreen", "updateMalwareList" }, fake.Calls.Select(c => c.Method));
        Assert.Equal("checkout", fake.Calls[0].Args["screen"]);
        Assert.Null(fake.Calls[0].Args["secure"]);
        Assert.Equal(false, fake.Calls[1].Args["secure"]);
        Assert.Equal(new byte[] { 0, 255, 16 }, (byte[])fake.Calls[3].Args["publicKey"]!);
    }

    // Plano 44: the threat detectors of the native core are reachable; the lists go as the map the bridges decode.
    [Fact]
    public async Task CollectSignalsSnapshotForwardsSessionScreenAndDeviceThreat()
    {
        var fake = new Fake { Reply = _ => new Dictionary<string, object?>() };
        var sdk = new SentomaruSdk(fake);
        await sdk.CollectSignalsSnapshotAsync(rasp: true, session: true, screen: true,
            deviceThreat: new DeviceThreatSignals(new[] { "com.example.tool" }, new[] { "com.example.ime" }));
        var args = fake.Calls[0].Args;
        Assert.Equal(true, args["session"]);
        Assert.Equal(true, args["screen"]);
        var map = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object?>>(args["deviceThreat"]);
        Assert.Equal(new[] { "com.example.tool" }, Assert.IsAssignableFrom<IEnumerable<string>>(map["riskyAccessibilityPackages"]));
        Assert.Equal(new[] { "com.example.ime" }, Assert.IsAssignableFrom<IEnumerable<string>>(map["knownInputMethodPackages"]));
        // Absent = off, and the previous positional shape still compiles and sends the three as null.
        await sdk.CollectSignalsSnapshotAsync(true, null, CancellationToken.None);
        Assert.Null(fake.Calls[1].Args["session"]);
        Assert.Null(fake.Calls[1].Args["screen"]);
        Assert.Null(fake.Calls[1].Args["deviceThreat"]);
        Assert.Null(fake.Calls[1].Args["virtualized"]);
        await sdk.CollectSignalsSnapshotAsync(virtualized: true);
        Assert.Equal(true, fake.Calls[2].Args["virtualized"]);
        Assert.Throws<ArgumentNullException>(() => new DeviceThreatSignals(null!, Array.Empty<string>()));
    }

    [Fact]
    public async Task BodyAndSealedLoadBytesPassThroughUnchanged()
    {
        var fake = new Fake { Reply = _ => new Dictionary<string, object?>() };
        await new SentomaruSdk(fake).SignAsync("GET", "https://api.example.test/x", "op", new byte[] { 0, 255, 16 });
        Assert.Equal(new byte[] { 0, 255, 16 }, (byte[])fake.Calls[0].Args["body"]!);
        var loaded = await new SentomaruSdk(new Fake { Reply = _ => new byte[] { 0, 255, 16 } }).SealedLoadAsync("k");
        Assert.Equal(new byte[] { 0, 255, 16 }, loaded);
    }

    [Fact]
    public async Task TheFacadeAddsNoDefaultAnOmittedOptionGoesAsNull()
    {
        var fake = new Fake { Reply = _ => new Dictionary<string, object?>() };
        await new SentomaruSdk(fake).EnrollAsync(new EnrollmentChallenge("id", "tok", 1_800_000_000_000, "YQ=="));
        Assert.Null(fake.Calls[0].Args["strongBox"]);
        Assert.Null(fake.Calls[0].Args["requiresHardware"]);
        Assert.True(fake.Calls[0].Args.ContainsKey("strongBox"));
    }

    [Fact]
    public async Task TheChallengeGoesAsTheMapTheNativeBridgeDecodes()
    {
        var fake = new Fake { Reply = _ => new Dictionary<string, object?>() };
        await new SentomaruSdk(fake).EnrollAsync(EnrollmentChallenge.FromBackendResponse("cid", "tok", "YQ==", DateTimeOffset.FromUnixTimeMilliseconds(1_800_000_000_000)));
        var map = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object?>>(fake.Calls[0].Args["challenge"]);
        Assert.Equal(new[] { "attestationChallengeB64", "expiresAtEpochMs", "id", "token" }, map.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
        Assert.Equal("cid", map["id"]);
        Assert.Equal(1_800_000_000_000L, map["expiresAtEpochMs"]);
    }

    [Fact]
    public async Task AStableCodeIsKeptAndAnyOtherFailureIsAChannelError()
    {
        var kept = await Assert.ThrowsAsync<SentomaruException>(() => new SentomaruSdk(new Fake { Throw = new SentomaruException("NotInitialized", "x") }).StateAsync());
        Assert.Equal("NotInitialized", kept.Code);
        var other = await Assert.ThrowsAsync<SentomaruException>(() => new SentomaruSdk(new Fake { Throw = new InvalidOperationException("boom") }).StateAsync());
        Assert.Equal("ChannelError", other.Code);
        var wrongShape = await Assert.ThrowsAsync<SentomaruException>(() => new SentomaruSdk(new Fake { Reply = _ => 42 }).StateAsync());
        Assert.Equal("ChannelError", wrongShape.Code);
    }

    [Fact]
    public async Task ACancellationIsNotTurnedIntoAChannelError()
    {
        using var cts = new CancellationTokenSource();
        var fake = new Fake { Throw = new OperationCanceledException() };
        await Assert.ThrowsAsync<OperationCanceledException>(() => new SentomaruSdk(fake).StateAsync(cts.Token));
    }

    [Fact]
    public void TheContractRepliesTheFacadeKnows()
    {
        Assert.All(Methods, m => Assert.Contains(m.Reply, new[] { "void", "string", "string?", "map", "list", "bool", "bytes" }));
    }
}
