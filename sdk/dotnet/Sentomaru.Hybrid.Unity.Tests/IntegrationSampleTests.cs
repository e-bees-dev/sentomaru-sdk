using Sentomaru.Hybrid;
using Sentomaru.Unity.Samples.Integration;
using Xunit;

namespace Sentomaru.Hybrid.Unity.Tests;

/// <summary>The mechanics of the Integration sample (Samples~/Integration/SentomaruIntegrationFlow.cs, the Unity-free part) against a fake native layer. Runs without an Editor.</summary>
public class IntegrationSampleTests
{
    private sealed class FakeNative : INativeSentomaru
    {
        public readonly List<string> Calls = new();
        public string State = "NotEnrolled";
        public string? FailMethod;
        public string FailCode = "ChannelError";
        public IReadOnlyDictionary<string, object?>? LastEnroll;
        public Task<object?> CallAsync(string method, IReadOnlyDictionary<string, object?> args, CancellationToken cancellationToken = default)
        {
            Calls.Add(method);
            if (method == FailMethod) throw new SentomaruException(FailCode, "fake");
            if (method == "enroll") LastEnroll = args;
            object? reply = method switch
            {
                "state" => State,
                "enroll" => new Dictionary<string, object?>(),
                _ => null,
            };
            return Task.FromResult(reply);
        }
    }

    private static readonly FlowConfig Config = new() { Organization = "o", App = "a", Environment = "hml", EnrollmentUrl = "https://api.example.invalid/x", AllowedHost = "api.example.invalid" };
    private static Task<EnrollmentChallenge> Challenge(CancellationToken _) => Task.FromResult(new EnrollmentChallenge("id", "tok", 1_800_000_000_000, "YQ=="));

    [Fact]
    public async Task NotEnrolledInitializesAsksTheBackendAndEnrolls()
    {
        var native = new FakeNative { State = "NotEnrolled" };
        var asked = 0;
        var report = await SentomaruIntegrationFlow.PrepareAsync(new SentomaruSdk(native), "Android", Config, ct => { asked++; return Challenge(ct); });
        Assert.True(report.Ready);
        Assert.Equal(1, asked);
        Assert.Equal(new[] { "initialize", "state", "enroll" }, native.Calls);
        Assert.Equal(new[] { "initialize OK", "state NotEnrolled", "enroll OK" }, report.Log);
        var challenge = (IReadOnlyDictionary<string, object?>)native.LastEnroll!["challenge"]!;
        Assert.Equal("id", challenge["id"]);
    }

    [Fact]
    public async Task EnrolledDoesNotAskTheBackendNorEnroll()
    {
        var native = new FakeNative { State = "Enrolled" };
        var report = await SentomaruIntegrationFlow.PrepareAsync(new SentomaruSdk(native), "IPhonePlayer", Config, _ => throw new InvalidOperationException("must not be called"));
        Assert.True(report.Ready);
        Assert.Equal(new[] { "initialize", "state" }, native.Calls);
    }

    [Fact]
    public async Task AnInvalidatedKeyStopsAndLeavesTheDecisionToTheGame()
    {
        var native = new FakeNative { State = "KeyInvalidated" };
        var report = await SentomaruIntegrationFlow.PrepareAsync(new SentomaruSdk(native), "Android", Config, Challenge);
        Assert.False(report.Ready);
        Assert.True(report.NeedsAttention);
        Assert.DoesNotContain("enroll", native.Calls);
        Assert.DoesNotContain("reset", native.Calls);
    }

    [Theory]
    [InlineData("WindowsEditor")] [InlineData("OSXEditor")] [InlineData("WebGLPlayer")]
    public async Task UnsupportedPlatformsNeverTouchTheNativeSide(string platform)
    {
        var native = new FakeNative();
        var report = await SentomaruIntegrationFlow.PrepareAsync(new SentomaruSdk(native), platform, Config, Challenge);
        Assert.False(report.Ready);
        Assert.Equal(ErrorClass.UnsupportedPlatform, report.Error);
        Assert.Equal(FlowStep.Platform, report.FailedAt);
        Assert.Empty(native.Calls);
    }

    [Theory]
    [InlineData("initialize", "ConfigurationError", FlowStep.Initialize, ErrorClass.Configuration)]
    [InlineData("initialize", "InvalidArgument", FlowStep.Initialize, ErrorClass.Configuration)]
    [InlineData("state", "NotInitialized", FlowStep.State, ErrorClass.Configuration)]
    [InlineData("state", "ChannelError", FlowStep.State, ErrorClass.Retry)]
    [InlineData("enroll", "Cancelled", FlowStep.Enroll, ErrorClass.Retry)]
    [InlineData("enroll", "Unsupported:APP_ATTEST", FlowStep.Enroll, ErrorClass.Refused)]
    public async Task EachFailureNamesTheStepTheCodeAndTheClass(string method, string code, FlowStep step, ErrorClass cls)
    {
        var native = new FakeNative { State = "NotEnrolled", FailMethod = method, FailCode = code };
        var report = await SentomaruIntegrationFlow.PrepareAsync(new SentomaruSdk(native), "Android", Config, Challenge);
        Assert.False(report.Ready);
        Assert.Equal(step, report.FailedAt);
        Assert.Equal(code, report.ErrorCode);
        Assert.Equal(cls, report.Error);
        Assert.Equal(step + " FAIL " + code, report.Log[^1]);
    }

    [Fact]
    public async Task ABackendChallengeFailureIsReportedAsAnEnrollStepFailureAndNothingIsEnrolled()
    {
        var native = new FakeNative { State = "EnrollmentRequired" };
        var report = await SentomaruIntegrationFlow.PrepareAsync(new SentomaruSdk(native), "Android", Config,
            _ => throw new SentomaruException("ChannelError", "challenge request failed"));
        Assert.Equal(FlowStep.Enroll, report.FailedAt);
        Assert.Equal(ErrorClass.Retry, report.Error);
        Assert.DoesNotContain("enroll", native.Calls);
    }

    [Fact]
    public void EveryBridgeErrorCodeOfTheContractHasAClass()
    {
        var contract = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "contracts/sdk/hybrid-bridge-v1.json"))).RootElement;
        foreach (var code in contract.GetProperty("bridgeErrorCodes").EnumerateArray().Select(c => c.GetString()!))
            Assert.NotEqual(ErrorClass.Refused, SentomaruIntegrationFlow.Classify(code));
        Assert.Equal(ErrorClass.None, SentomaruIntegrationFlow.Classify(null));
    }

    [Fact]
    public void TheSampleLogsNothingButStepsAndCodes()
    {
        var source = File.ReadAllText(Path.Combine(RepoRoot(), "sdk/unity/package/com.ebees.sentomaru.unity/Samples~/Integration/SentomaruIntegration.cs"));
        Assert.DoesNotContain("sessionId", source, StringComparison.OrdinalIgnoreCase);
        var flow = File.ReadAllText(Path.Combine(RepoRoot(), "sdk/unity/package/com.ebees.sentomaru.unity/Samples~/Integration/SentomaruIntegrationFlow.cs"));
        Assert.DoesNotContain("UnityEngine", flow);
    }

    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "contracts/sdk/hybrid-bridge-v1.json"))) dir = Path.GetDirectoryName(dir);
        return dir ?? throw new DirectoryNotFoundException("repo root");
    }
}
