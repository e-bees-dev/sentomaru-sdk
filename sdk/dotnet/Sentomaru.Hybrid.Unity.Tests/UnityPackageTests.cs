using System.Text.Json;
using System.Text.RegularExpressions;
using Sentomaru.Hybrid;
using Sentomaru.Unity;
using Xunit;

namespace Sentomaru.Hybrid.Unity.Tests;

/// <summary>
/// D-22d §6.1: the Unity adapter's shared parts against the same contract and vectors the other layers use, built at netstandard2.1.
/// The Unity transports are a delegate here (the fake `call`), exactly the seam <c>TextChannelNativeSentomaru</c> was made for.
/// </summary>
public class UnityPackageTests
{
    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "contracts/sdk/hybrid-bridge-v1.json"))) dir = Path.GetDirectoryName(dir);
        return dir ?? throw new DirectoryNotFoundException("contracts/sdk/hybrid-bridge-v1.json not found above " + AppContext.BaseDirectory);
    }

    private static readonly EnrollmentChallenge Challenge = new("id", "tok", 1_800_000_000_000, "YQ==");
    private static JsonElement Contract() => JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "contracts/sdk/hybrid-bridge-v1.json"))).RootElement.Clone();
    private static JsonElement Vectors() => JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "contracts/sdk/hybrid-bridge-v1-vectors.json"))).RootElement.Clone();

    [Fact]
    public void TheFacadeUnderTestIsTheNetStandard21Build()
        => Assert.Equal(".NETStandard,Version=v2.1", typeof(SentomaruSdk).Assembly.GetCustomAttributes(typeof(System.Runtime.Versioning.TargetFrameworkAttribute), false)
            .Cast<System.Runtime.Versioning.TargetFrameworkAttribute>().Single().FrameworkName);

    [Fact]
    public void TheShippedContractVersionConstantMatchesTheContractFile()
    {
        var source = File.ReadAllText(Path.Combine(RepoRoot(), "sdk/unity/package/com.ebees.sentomaru.unity/Runtime/SentomaruUnity.cs"));
        var declared = Regex.Match(source, "ContractVersion = \"([^\"]+)\"").Groups[1].Value;
        Assert.Equal(Contract().GetProperty("contract").GetString(), declared);
    }

    [Fact]
    public void CapabilitiesCoverEveryContractMethodAndAndroidSupportsAll()
    {
        foreach (var method in Contract().GetProperty("methods").EnumerateArray().Select(m => m.GetProperty("name").GetString()!))
        {
            Assert.True(SentomaruCapabilities.IsSupported(SentomaruCapabilities.Android, method), method);
            Assert.True(SentomaruCapabilities.IsSupportedOnRuntimePlatform("Android", method), method);
            Assert.False(SentomaruCapabilities.IsSupportedOnRuntimePlatform("WindowsEditor", method), method);
        }
    }

    [Theory]
    [InlineData("reattestationDue")] [InlineData("reattestIfDue")] [InlineData("reattest")]
    [InlineData("sealedConfigure")] [InlineData("sealedLoad")] [InlineData("sealedString")]
    public void IosDoesNotSupportReattestOrSealed(string method)
    {
        Assert.False(SentomaruCapabilities.IsSupportedOnRuntimePlatform("IPhonePlayer", method));
        Assert.False(SentomaruCapabilities.IsSupported("nonsense", method));
    }

    [Fact]
    public void IosSupportsTheCommonMethods() => Assert.True(SentomaruCapabilities.IsSupportedOnRuntimePlatform("IPhonePlayer", "sign"));

    private sealed class Recorder : INativeSentomaru
    {
        public readonly List<string> Calls = new();
        public bool Due;
        public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
        {
            Calls.Add(method);
            object? reply = method switch
            {
                "reattestationDue" => Due,
                "reattestIfDue" => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["kind"] = "completed" },
                _ => null,
            };
            return Task.FromResult(reply);
        }
    }

    private sealed class ArgsRecorder : INativeSentomaru
    {
        public readonly List<(string Method, IReadOnlyDictionary<string, object?> Args)> Calls = new();
        public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
        {
            Calls.Add((method, args));
            return Task.FromResult<object?>(method == "state" ? "notEnrolled" : null);
        }
    }

    // Plano 43, lacuna 8: the Unity layer names itself in `initialize` (the native core declares `sentomaru_<native>+unity`), over
    // whatever the game passed, and touches no other call.
    [Fact]
    public async Task TheWrapperDecoratorNamesUnityOnInitializeOnly()
    {
        var native = new ArgsRecorder();
        var named = new WrapperDeclaringNativeSentomaru(native);
        await named.CallAsync("initialize", new Dictionary<string, object?> { ["organization"] = "org", ["sdkWrapper"] = "flutter" });
        await named.CallAsync("state", new Dictionary<string, object?>());
        Assert.Equal("unity", native.Calls[0].Args["sdkWrapper"]);
        Assert.Equal("org", native.Calls[0].Args["organization"]);
        Assert.False(native.Calls[1].Args.ContainsKey("sdkWrapper"));
        var entry = File.ReadAllText(Path.Combine(RepoRoot(), "sdk/unity/package/com.ebees.sentomaru.unity/Runtime/SentomaruUnity.cs"));
        Assert.Equal(2, Regex.Matches(entry, @"new LockingNativeSentomaru\(new WrapperDeclaringNativeSentomaru\(new TextChannelNativeSentomaru\(").Count);
    }

    [Theory]
    [InlineData("IPhonePlayer")] [InlineData("WindowsEditor")]
    public async Task ReattestationRunIfDueDoesNotCallTheNativeSideWhereUnsupported(string platform)
    {
        var native = new Recorder();
        var result = await SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(native), platform);
        Assert.Equal(ReattestationOutcome.Unsupported, result.Outcome);
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task ReattestationRunIfDueSendsNothingWhenNotDue()
    {
        var native = new Recorder { Due = false };
        var result = await SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(native), "Android");
        Assert.Equal(ReattestationOutcome.NotDue, result.Outcome);
        Assert.Equal(new[] { "reattestationDue" }, native.Calls);
    }

    [Fact]
    public async Task ReattestationRunIfDueRunsReattestIfDueWhenDueOnAndroid()
    {
        var native = new Recorder { Due = true };
        var result = await SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(native), "Android", strongBox: true);
        Assert.Equal(ReattestationOutcome.Ran, result.Outcome);
        Assert.Equal("completed", result.Reply!["kind"]);
        Assert.Equal(new[] { "reattestationDue", "reattestIfDue" }, native.Calls);
    }

    [Fact]
    public async Task TheUnsupportedPlatformAdapterAnswersChannelErrorForEveryContractMethod()
    {
        var native = new UnsupportedPlatformNativeSentomaru("WindowsEditor");
        foreach (var method in Contract().GetProperty("methods").EnumerateArray().Select(m => m.GetProperty("name").GetString()!))
        {
            var error = await Assert.ThrowsAsync<SentomaruException>(() => native.CallAsync(method, new Dictionary<string, object?>()));
            Assert.Equal("ChannelError", error.Code);
            Assert.Contains("WindowsEditor", error.Message);
        }
    }

    [Fact]
    public async Task TheUnsupportedAdapterBehindTheFacadeKeepsTheChannelErrorCode()
    {
        var sdk = new SentomaruSdk(new LockingNativeSentomaru(new UnsupportedPlatformNativeSentomaru("WebGLPlayer")));
        var error = await Assert.ThrowsAsync<SentomaruException>(() => sdk.StateAsync());
        Assert.Equal("ChannelError", error.Code);
    }

    [Fact]
    public async Task ATextChannelBehindTheLockRefusesALaterInitializeThatWidensHostsBeforeTheTransportIsCalled()
    {
        var calls = 0;
        var native = new LockingNativeSentomaru(new TextChannelNativeSentomaru((m, a, t) => { calls++; return """{"value":null}"""; }));
        var sdk = new SentomaruSdk(native);
        await sdk.InitializeAsync("o", "a", "hml", "https://api.example.test/e", new[] { "api.example.test" });
        var error = await Assert.ThrowsAsync<SentomaruException>(() =>
            sdk.InitializeAsync("o", "a", "hml", "https://api.example.test/e", new[] { "api.example.test", "evil.example.test" }));
        Assert.Equal("ConfigurationError", error.Code);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task EveryContractMethodRoundTripsThroughTheFacadeAndTheTextChannel()
    {
        // The reply the fake transport gives per contract reply type; the facade must accept each one.
        string ReplyFor(string reply) => reply switch
        {
            "void" => """{"value":null}""", "string" => """{"value":"s"}""", "string?" => """{"value":null}""", "map" => """{"value":{"a":"b"}}""",
            "list" => """{"value":[]}""", "bool" => """{"value":true}""", "bytes" => """{"value":"AQID"}""", _ => throw new ArgumentException(reply),
        };
        var sdkFor = new Dictionary<string, Func<SentomaruSdk, Task>>
        {
            ["initialize"] = sdk => sdk.InitializeAsync("o", "a", "hml", "https://api.example.test/e", new[] { "api.example.test" }),
            ["state"] = sdk => sdk.StateAsync(), ["reenrollmentReason"] = sdk => sdk.ReenrollmentReasonAsync(), ["enroll"] = sdk => sdk.EnrollAsync(Challenge),
            ["rotate"] = sdk => sdk.RotateAsync(Challenge), ["sign"] = sdk => sdk.SignAsync("POST", "https://api.example.test/x", "op", new byte[] { 1, 2, 3 }),
            ["reset"] = sdk => sdk.ResetAsync(), ["collectSignals"] = sdk => sdk.CollectSignalsAsync(), ["collectSignalsSnapshot"] = sdk => sdk.CollectSignalsSnapshotAsync(),
            ["sessionId"] = sdk => sdk.SessionIdAsync(), ["renewSession"] = sdk => sdk.RenewSessionAsync(), ["reattestationDue"] = sdk => sdk.ReattestationDueAsync(),
            ["reattestIfDue"] = sdk => sdk.ReattestIfDueAsync(), ["reattest"] = sdk => sdk.ReattestAsync(), ["sealedConfigure"] = sdk => sdk.SealedConfigureAsync(),
            ["sealedLoad"] = sdk => sdk.SealedLoadAsync("k"), ["sealedString"] = sdk => sdk.SealedStringAsync("k"),
            ["markScreen"] = sdk => sdk.MarkScreenAsync("checkout"), ["unmarkScreen"] = sdk => sdk.UnmarkScreenAsync("checkout"),
            ["updateMalwareList"] = sdk => sdk.UpdateMalwareListAsync("{}", new byte[] { 1, 2, 3 }),
        };
        foreach (var m in Contract().GetProperty("methods").EnumerateArray())
        {
            var name = m.GetProperty("name").GetString()!;
            string? seen = null;
            var sdk = new SentomaruSdk(new TextChannelNativeSentomaru((method, args, timeout) => { seen = method; return ReplyFor(m.GetProperty("reply").GetString()!); }));
            await sdkFor[name](sdk);
            Assert.Equal(name, seen);
        }
        Assert.Equal(Contract().GetProperty("methods").GetArrayLength(), sdkFor.Count);
    }

    [Fact]
    public async Task ABodyCrossesAsTheVectorsCanonicalBase64AndASealedReplyComesBackAsBytes()
    {
        foreach (var vector in Vectors().GetProperty("bytes").EnumerateArray())
        {
            var bytes = Convert.FromHexString(vector.GetProperty("hex").GetString()!);
            var base64 = vector.GetProperty("base64").GetString()!;
            string? sent = null;
            await new SentomaruSdk(new TextChannelNativeSentomaru((m, a, t) => { sent = a; return """{"value":{}}"""; }))
                .SignAsync("POST", "https://api.example.test/x", "op", bytes);
            Assert.Equal(base64, TextJson.Read(sent!) is IReadOnlyDictionary<string, object?> map ? map["body"] : null);
            var loaded = await new SentomaruSdk(new TextChannelNativeSentomaru((m, a, t) => "{\"value\":\"" + base64 + "\"}")).SealedLoadAsync("k");
            Assert.Equal(bytes, loaded);
        }
        foreach (var vector in Vectors().GetProperty("bytesRejected").EnumerateArray())
        {
            var base64 = vector.GetProperty("base64").GetString()!;
            var sdk = new SentomaruSdk(new TextChannelNativeSentomaru((m, a, t) => "{\"value\":" + JsonSerializer.Serialize(base64) + "}"));
            var error = await Assert.ThrowsAsync<SentomaruException>(() => sdk.SealedLoadAsync("k"));
            Assert.Equal("ChannelError", error.Code);
        }
    }

    [Fact]
    public async Task TheTransportRunsOffTheCallingThreadAndATimeoutReplyIsAChannelError()
    {
        var caller = Environment.CurrentManagedThreadId;
        var ran = -1;
        using var ranSignal = new ManualResetEventSlim(false);
        var native = new TextChannelNativeSentomaru((m, a, t) => { ran = Environment.CurrentManagedThreadId; ranSignal.Set(); Assert.Equal(35_000, t); return """{"code":"ChannelError","message":"timeout"}"""; });
        var call = native.CallAsync("state", new Dictionary<string, object?>());
        // Block the calling thread until the transport has run: it cannot have run on it, so the thread ids differ for sure (without the block, the
        // pool could hand the transport the very thread the caller gave back at its first await, and the test failed at random).
#pragma warning disable xUnit1031
        Assert.True(ranSignal.Wait(TimeSpan.FromSeconds(5)));
        var error = await Assert.ThrowsAsync<SentomaruException>(() => call);
#pragma warning restore xUnit1031
        Assert.NotEqual(caller, ran);
        Assert.Equal("timeout", error.Message);
    }

    [Fact]
    public async Task CancellingStopsTheWaitButNotTheTransportCallOnNetStandard()
    {
        var started = new SemaphoreSlim(0);
        var release = new SemaphoreSlim(0);
        var finished = false;
        var native = new TextChannelNativeSentomaru((m, a, t) => { started.Release(); release.Wait(TimeSpan.FromSeconds(5)); finished = true; return """{"value":"s"}"""; });
        using var cts = new CancellationTokenSource();
        var call = native.CallAsync("state", new Dictionary<string, object?>(), cts.Token);
        Assert.True(started.Wait(TimeSpan.FromSeconds(5)));
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        release.Release();
        for (var i = 0; i < 50 && !finished; i++) await Task.Delay(20);
        Assert.True(finished);
    }

    [Fact]
    public async Task ATransportFailureIsNotRecodedByTheTextChannelAndBecomesChannelErrorInTheFacade()
    {
        var native = new TextChannelNativeSentomaru((m, a, t) => throw new InvalidOperationException("boom"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => native.CallAsync("state", new Dictionary<string, object?>()));
        var error = await Assert.ThrowsAsync<SentomaruException>(() => new SentomaruSdk(native).StateAsync());
        Assert.Equal("ChannelError", error.Code);
    }

    [Fact]
    public async Task InvalidJsonFromTheTransportIsAChannelErrorThroughTheFacade()
    {
        foreach (var bad in new[] { "", "not json", "{\"value\":", "[1]", "{\"value\":1} x" })
        {
            var error = await Assert.ThrowsAsync<SentomaruException>(() => new SentomaruSdk(new TextChannelNativeSentomaru((m, a, t) => bad)).StateAsync());
            Assert.Equal("ChannelError", error.Code);
        }
    }

    [Fact]
    public void TextJsonWritesAndReadsEscapesNumbersNestingAndRefusesBadText()
    {
        var args = new Dictionary<string, object?>
        {
            ["s"] = "a\"b\\c\n\t\u0001é😀", ["i"] = 3, ["l"] = 5_000_000_000L, ["d"] = 1.5, ["b"] = true, ["n"] = null,
            ["list"] = new List<string> { "x", "y" }, ["map"] = new Dictionary<string, string> { ["k"] = "v" },
        };
        var read = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object?>>(TextJson.Read(TextJson.Write(args)));
        Assert.Equal("a\"b\\c\n\t\u0001é😀", read["s"]);
        Assert.Equal(3L, read["i"]);
        Assert.Equal(5_000_000_000L, read["l"]);
        Assert.Equal(1.5, read["d"]);
        Assert.Equal(true, read["b"]);
        Assert.Null(read["n"]);
        Assert.Equal(new object?[] { "x", "y" }, Assert.IsType<List<object?>>(read["list"]).ToArray());
        Assert.Equal("v", Assert.IsAssignableFrom<IReadOnlyDictionary<string, object?>>(read["map"])["k"]);
        // The standard parser reads what is written (the Kotlin side uses org.json).
        using var doc = JsonDocument.Parse(TextJson.Write(args));
        Assert.Equal("a\"b\\c\n\t\u0001é😀", doc.RootElement.GetProperty("s").GetString());
        Assert.Equal("\u00e9\ud83d\ude00", TextJson.Read("\"\\u00e9\\ud83d\\ude00\""));
        foreach (var bad in new[] { "", "{", "[1,", "{\"a\" 1}", "tru", "\"x", "01x", "{\"a\":1,}", "[1 2]", "\"\\q\"", new string('[', 100) })
            Assert.Throws<FormatException>(() => TextJson.Read(bad));
        Assert.Throws<ArgumentException>(() => TextJson.Write(new Dictionary<string, object?> { ["x"] = new object() }));
        Assert.Throws<ArgumentException>(() => TextJson.Write(new Dictionary<string, object?> { ["x"] = double.NaN }));
    }

    /// <summary>Geo: Unity collects no location. A position the app passes in `optional` reaches the native `sign` as given and the
    /// signed header the native side returns is put on the request; without it nothing is sent and no earlier value is reused.</summary>
    [Fact]
    public async Task SignPassesTheLocationHeaderThroughAndAddsNoneWhenTheAppOmitsIt()
    {
        const string name = "x-sentomaru-location", position = "{\"latitude\":1,\"longitude\":2}";
        var sent = new List<string>();
        var sdk = new SentomaruSdk(new TextChannelNativeSentomaru((method, args, timeout) =>
        {
            sent.Add(args);
            return """{"value":{"x-sentomaru-location":"{\"latitude\":1,\"longitude\":2}"}}""";
        }));
        var reply = await sdk.SignAsync("POST", "https://api.example.test/x", "op", null, new Dictionary<string, string> { [name] = position });
        var set = new Dictionary<string, string>();
        SignedRequestHeaders.Apply(SignedRequestHeaders.FromReply(reply), (k, v) => set[k] = v);
        Assert.Equal(position, set[name]);
        await sdk.SignAsync("POST", "https://api.example.test/x", "op", null);
        var first = (IReadOnlyDictionary<string, object?>)TextJson.Read(sent[0])!;
        Assert.Equal(position, ((IReadOnlyDictionary<string, object?>)first["optional"]!)[name]);
        Assert.DoesNotContain(name, sent[1]);
    }

    [Fact]
    public void SignedRequestHeadersAttachesOnlyWellFormedHeaders()
    {
        var set = new Dictionary<string, string>();
        SignedRequestHeaders.Apply(SignedRequestHeaders.FromReply(new Dictionary<string, object?>
        {
            ["Signature"] = "sig1=:abc:", ["Content-Digest"] = "sha-256=:xyz:", ["Signature-Input"] = "sig1=(\"@method\")",
        }), (k, v) => set[k] = v);
        Assert.Equal(3, set.Count);
        Assert.Equal("sig1=:abc:", set["Signature"]);

        foreach (var bad in new Dictionary<string, string>[]
        {
            new() { ["Bad Name"] = "v" }, new() { [""] = "v" }, new() { ["X"] = "a\r\nInjected: 1" }, new() { ["X:"] = "v" },
        })
        {
            var attached = new List<string>();
            var error = Assert.Throws<SentomaruException>(() => SignedRequestHeaders.Apply(bad, (k, v) => attached.Add(k)));
            Assert.Equal("ChannelError", error.Code);
        }
        Assert.Equal("ChannelError", Assert.Throws<SentomaruException>(() => SignedRequestHeaders.FromReply(new Dictionary<string, object?> { ["X"] = 1L })).Code);
    }

    [Theory]
    [InlineData("12.0", "15.0")]
    [InlineData("14.9.9", "15.0")]
    [InlineData("15.0", "15.0")]
    [InlineData("15.1", "15.1")]
    [InlineData("16", "16")]
    [InlineData("17.2.1", "17.2.1")]
    [InlineData(null, "15.0")]
    [InlineData("", "15.0")]
    [InlineData("abc", "15.0")]
    [InlineData("12.x", "15.0")]
    public void TheIosDeploymentTargetIsRaisedToTheFloorAndNeverLowered(string? current, string expected)
        => Assert.Equal(expected, IosDeploymentTarget.AtLeastMinimum(current));

    [Theory]
    [InlineData(21, true)]
    [InlineData(25, true)]
    [InlineData(27, true)]
    [InlineData(28, false)]
    [InlineData(34, false)]
    public void AnAndroidMinSdkBelow28IsRefusedWithAMessageThatNamesTheFloor(int minSdk, bool refused)
    {
        var message = AndroidRequirements.CheckMinSdk(minSdk);
        Assert.Equal(refused, message is not null);
        if (refused) Assert.Contains("28", message);
    }

    private static object? PlainElement(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Object => e.EnumerateObject().ToDictionary(p => p.Name, p => PlainElement(p.Value)),
        JsonValueKind.Array => e.EnumerateArray().Select(PlainElement).ToList(),
        JsonValueKind.String => e.GetString(),
        JsonValueKind.Number => e.GetInt64(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    private static JsonElement Catalog() => JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "contracts/sdk/signals-catalog-v1.json"))).RootElement.Clone();

    [Fact]
    public void TheBindingsCatalogVersionsAreTheOnesOfTheSharedCatalog()
    {
        var catalog = Catalog();
        Assert.Equal(SignalsCatalogInfo.Version, catalog.GetProperty("version").GetString());
        Assert.Equal(catalog.GetProperty("version").GetString(), Vectors().GetProperty("catalogVersion").GetString());
        var screen = catalog.GetProperty("capabilities").EnumerateArray().Single(c => c.GetProperty("capabilityId").GetString() == "screen_capture");
        Assert.Equal(SignalsCatalogInfo.ScreenCaptureVersion, screen.GetProperty("version").GetString());
    }

    [Fact]
    public void EveryObservationOfTheSharedVectorsIsInTheCatalogWithItsVersionSourceAndStates()
    {
        var capabilities = Catalog().GetProperty("capabilities").EnumerateArray().ToDictionary(c => c.GetProperty("capabilityId").GetString()!);
        var vectors = Vectors();
        var observed = vectors.GetProperty("snapshots").EnumerateArray().SelectMany(s => s.GetProperty("observations").EnumerateArray())
            .Concat(vectors.GetProperty("screenCapture").EnumerateArray().Select(v => v.GetProperty("observation"))).ToList();
        Assert.NotEmpty(observed);
        foreach (var o in observed)
        {
            var id = o.GetProperty("capabilityId").GetString()!;
            Assert.True(capabilities.TryGetValue(id, out var entry), id + " is not in the catalog");
            Assert.Equal(entry.GetProperty("version").GetString(), o.GetProperty("version").GetString());
            Assert.Equal(entry.GetProperty("source").GetString(), o.GetProperty("source").GetString());
            Assert.Contains(o.GetProperty("state").GetString(), entry.GetProperty("supportedStates").EnumerateArray().Select(x => x.GetString()));
        }
    }

    [Fact]
    public void EveryStateTheCatalogAllowsCrossesTheBridgeAndComesOutInTheHeaderUnchanged()
    {
        var wireToBridge = new Dictionary<string, string> { ["DETECTED"] = "detected", ["NOT_DETECTED"] = "not_detected", ["UNKNOWN"] = "unknown", ["UNSUPPORTED"] = "unsupported", ["ERROR"] = "error" };
        var checkedPairs = 0;
        foreach (var capability in Catalog().GetProperty("capabilities").EnumerateArray())
        {
            var id = capability.GetProperty("capabilityId").GetString()!;
            foreach (var state in capability.GetProperty("supportedStates").EnumerateArray().Select(x => x.GetString()!))
            {
                var reply = new Dictionary<string, object?>
                {
                    ["collectedAt"] = "2026-11-04T20:00:00Z", ["durationMs"] = 1L,
                    ["observations"] = new List<object?> { new Dictionary<string, object?> {
                        ["capabilityId"] = id, ["version"] = capability.GetProperty("version").GetString(), ["state"] = wireToBridge[state],
                        ["source"] = capability.GetProperty("source").GetString(), ["observedAt"] = "2026-11-04T20:00:00Z", ["data"] = new Dictionary<string, object?>() } },
                };
                using var header = JsonDocument.Parse(SignalsHeader.Build(SignalsReader.ReadSnapshot(reply)));
                var observation = header.RootElement.GetProperty("observations")[0];
                Assert.Equal(id, observation.GetProperty("capabilityId").GetString());
                Assert.Equal(state, observation.GetProperty("state").GetString());
                checkedPairs++;
            }
        }
        Assert.True(checkedPairs >= 34);
    }

    /// <summary>
    /// w202 G12: the native debugger_attached signal (JDWP) reaches a Unity app on Android. Each reply of the vectors crosses the text
    /// channel the Unity Android transport uses (the fake `call`) and reads, in the netstandard2.1 build, into the stated typed detail.
    /// </summary>
    [Fact]
    public async Task TheNativeDebuggerAttachedSignalReachesTheUnityFacadeTypedInTheNetStandard21Build()
    {
        var count = 0;
        foreach (var vector in Vectors().GetProperty("debuggerAttached").EnumerateArray())
        {
            count++;
            string? method = null;
            var sdk = new SentomaruSdk(new TextChannelNativeSentomaru((m, args, timeout) =>
            {
                method = m;
                return "{\"value\":" + vector.GetProperty("reply").GetRawText() + "}";
            }));
            var reply = await sdk.CollectSignalsSnapshotAsync(rasp: true);
            Assert.Equal("collectSignalsSnapshot", method);
            var detail = SignalsReader.ReadDebuggerAttached(SignalsReader.ReadSnapshot(reply).Find("debugger_attached")!);
            var expect = vector.GetProperty("expect");
            Assert.Equal(Bool(expect.GetProperty("jdwpConnected")), detail!.JdwpConnected);
            Assert.Equal(Bool(expect.GetProperty("jdwpWaiting")), detail.JdwpWaiting);
            Assert.Equal(expect.GetProperty("notMeasured").EnumerateArray().Select(e => e.GetString()!).ToArray(), detail.NotMeasured.ToArray());
        }
        Assert.True(count >= 7);
    }

    private static bool? Bool(JsonElement e) => e.ValueKind == JsonValueKind.Null ? null : e.GetBoolean();

    [Fact]
    public void EverySharedScreenCaptureVectorReadsIntoTheStatedModelInTheNetStandard21Build()
    {
        var count = 0;
        foreach (var vector in Vectors().GetProperty("screenCapture").EnumerateArray())
        {
            count++;
            var snapshot = SignalsReader.ReadSnapshot((IReadOnlyDictionary<string, object?>)PlainElement(vector.GetProperty("reply"))!);
            var observation = Assert.Single(snapshot.Observations);
            var want = vector.GetProperty("observation");
            Assert.Equal(want.GetProperty("capabilityId").GetString(), observation.CapabilityId);
            Assert.Equal(want.GetProperty("source").GetString(), observation.Source);
            Assert.Equal(want.GetProperty("detail").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!), observation.Data);
            var expect = vector.GetProperty("expect");
            Assert.Equal(expect.GetProperty("state").GetString(), observation.State.ToString());
            var detail = SignalsReader.ReadScreenCapture(observation);
            if (expect.GetProperty("result").ValueKind == JsonValueKind.Null) { Assert.Null(detail); continue; }
            Assert.NotNull(detail);
            Assert.Equal(expect.GetProperty("result").GetString(), detail!.Result);
            Assert.Equal(expect.GetProperty("captures").GetInt32(), detail.Captures);
        }
        Assert.True(count >= 8);
    }

    [Fact]
    public void EverySharedSnapshotVectorReadsIntoItsObservationsInOrder()
    {
        var count = 0;
        foreach (var vector in Vectors().GetProperty("snapshots").EnumerateArray())
        {
            count++;
            var snapshot = SignalsReader.ReadSnapshot((IReadOnlyDictionary<string, object?>)PlainElement(vector.GetProperty("reply"))!);
            Assert.Equal(Vectors().GetProperty("collectedAt").GetString(), snapshot.CollectedAt);
            Assert.Equal(Vectors().GetProperty("durationMs").GetInt64(), snapshot.DurationMs);
            var want = vector.GetProperty("observations").EnumerateArray().ToArray();
            Assert.Equal(want.Length, snapshot.Observations.Count);
            for (var i = 0; i < want.Length; i++)
            {
                Assert.Equal(want[i].GetProperty("capabilityId").GetString(), snapshot.Observations[i].CapabilityId);
                Assert.Equal(want[i].GetProperty("state").GetString()!.Replace("_", ""), snapshot.Observations[i].State.ToString().ToUpperInvariant());
            }
        }
        Assert.True(count >= 4);
    }

    [Fact]
    public void TheSignalsHeaderOfEverySharedSnapshotVectorIsTheWireFormTheServerValidates()
    {
        var count = 0;
        foreach (var vector in Vectors().GetProperty("snapshots").EnumerateArray())
        {
            count++;
            var reply = (IReadOnlyDictionary<string, object?>)PlainElement(vector.GetProperty("reply"))!;
            var header = SignalsHeader.Build(SignalsReader.ReadSnapshot(reply));
            Assert.True(header.Length <= SignalsHeader.MaxLength);
            Assert.All(header, c => Assert.InRange(c, ' ', '~'));
            using var wire = JsonDocument.Parse(header);
            var root = wire.RootElement;
            Assert.Equal(Vectors().GetProperty("catalogVersion").GetString(), root.GetProperty("catalogVersion").GetString());
            Assert.Equal(Vectors().GetProperty("durationMs").GetInt64(), root.GetProperty("durationMs").GetInt64());
            Assert.Equal(new[] { "catalogVersion", "collectedAt", "durationMs", "observations" }, root.EnumerateObject().Select(p => p.Name));
            var expected = vector.GetProperty("observations").EnumerateArray().ToList();
            var actual = root.GetProperty("observations").EnumerateArray().ToList();
            Assert.Equal(expected.Count, actual.Count);
            for (var i = 0; i < expected.Count; i++)
            {
                foreach (var name in new[] { "capabilityId", "version", "state", "source" })
                    Assert.Equal(expected[i].GetProperty(name).GetString(), actual[i].GetProperty(name).GetString());
                Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$", actual[i].GetProperty("observedAt").GetString());
                Assert.Equal(DateTimeOffset.Parse(expected[i].GetProperty("observedAt").GetString()!), DateTimeOffset.Parse(actual[i].GetProperty("observedAt").GetString()!));
                Assert.Equal(expected[i].GetProperty("detail").EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal).Select(p => p.Name + "=" + p.Value.GetString()),
                    actual[i].GetProperty("detail").EnumerateObject().Select(p => p.Name + "=" + p.Value.GetString()));
            }
            Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$", root.GetProperty("collectedAt").GetString());
        }
        Assert.True(count >= 3);
    }

    [Fact]
    public void TheSignalsHeaderIsByteForByteTheNativeSdksShape()
    {
        var snapshot = new SignalsSnapshot("2026-11-04T17:00:00-03:00", 7, new[]
        {
            new SignalObservation("root_artifacts", "1.0.0", SignalState.NotDetected, "client_observed", "2026-11-04T20:00:00.5Z",
                new Dictionary<string, string> { ["b"] = "2", ["a"] = "caf\u00e9 \"q\" \\" }),
        });
        Assert.Equal(
            "{\"catalogVersion\":\"1.26.0\",\"collectedAt\":\"2026-11-04T20:00:00.000Z\",\"durationMs\":7,\"observations\":[" +
            "{\"capabilityId\":\"root_artifacts\",\"version\":\"1.0.0\",\"state\":\"NOT_DETECTED\",\"source\":\"client_observed\"," +
            "\"observedAt\":\"2026-11-04T20:00:00.500Z\",\"detail\":{\"a\":\"caf\\u00e9 \\\"q\\\" \\\\\",\"b\":\"2\"}}]}",
            SignalsHeader.Build(snapshot));
    }

    [Fact]
    public void ATooLongSignalsHeaderControlCharactersAndBadInstantsAreRefusedNeverCut()
    {
        SignalsSnapshot With(string detail, string instant = "2026-11-04T20:00:00Z") => new SignalsSnapshot(instant, 1, new[]
        {
            new SignalObservation("root_artifacts", "1.0.0", SignalState.Detected, "client_observed", instant, new Dictionary<string, string> { ["k"] = detail }),
        });
        Assert.Equal("InvalidRequest:HEADER_VALUE", Assert.Throws<SentomaruException>(() => SignalsHeader.Build(With(new string('x', 5000)))).Code);
        Assert.Equal("InvalidRequest:HEADER_VALUE", Assert.Throws<SentomaruException>(() => SignalsHeader.Build(With("a\nb"))).Code);
        Assert.Equal("ChannelError", Assert.Throws<SentomaruException>(() => SignalsHeader.Build(With("x", "yesterday"))).Code);
        Assert.Equal(SignalsHeader.MaxLength, 4096);
    }

    [Fact]
    public void MergeOptionalAddsTheHeaderKeepsTheCallersEntriesAndRefusesADuplicate()
    {
        var merged = SignalsHeader.MergeOptional(new Dictionary<string, string> { ["x-sentomaru-operation-id"] = "op1" }, "{}");
        Assert.Equal("{}", merged[SignalsHeader.Name]);
        Assert.Equal("op1", merged["x-sentomaru-operation-id"]);
        Assert.Equal("{}", SignalsHeader.MergeOptional(null, "{}")[SignalsHeader.Name]);
        Assert.Equal("InvalidRequest:HEADER_NAME", Assert.Throws<SentomaruException>(() =>
            SignalsHeader.MergeOptional(new Dictionary<string, string> { ["X-Sentomaru-Signals"] = "{}" }, "{}")).Code);
    }

    [Fact]
    public async Task SignalsHeaderAsyncCollectsOneSnapshotThroughTheBridgeAndForwardsItsOptions()
    {
        string? method = null;
        string? args = null;
        var sdk = new SentomaruSdk(new TextChannelNativeSentomaru((m, a, t) =>
        {
            method = m;
            args = a;
            return "{\"value\":{\"collectedAt\":\"2026-11-04T20:00:00Z\",\"durationMs\":3,\"observations\":[{\"capabilityId\":\"debugger\",\"version\":\"1.0.0\",\"state\":\"unknown\",\"source\":\"client_observed\",\"observedAt\":\"2026-11-04T20:00:00Z\",\"data\":{}}]}}";
        }));
        var header = await sdk.SignalsHeaderAsync(rasp: true, expectedSignerDigests: new[] { new string('0', 64) });
        Assert.Equal("collectSignalsSnapshot", method);
        Assert.Contains("\"rasp\":true", args);
        Assert.Contains(new string('0', 64), args);
        Assert.Contains("\"state\":\"UNKNOWN\"", header);
        // A native error stays the SDK's code.
        var failing = new SentomaruSdk(new TextChannelNativeSentomaru((m, a, t) => "{\"code\":\"NotInitialized\",\"message\":\"x\"}"));
        Assert.Equal("NotInitialized", (await Assert.ThrowsAsync<SentomaruException>(() => failing.SignalsHeaderAsync())).Code);
    }
}
