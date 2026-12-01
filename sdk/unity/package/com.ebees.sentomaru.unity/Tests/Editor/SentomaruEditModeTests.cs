using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using Sentomaru.Hybrid;
using Sentomaru.Unity;
using UnityEngine.Networking;

namespace Sentomaru.Unity.Tests
{
    /// <summary>
    /// EditMode tests of the UnityEngine-free parts, run by the Unity Test Runner (Window > General > Test Runner > EditMode). The same
    /// logic runs without Unity in sdk/dotnet/Sentomaru.Hybrid.Unity.Tests; these prove it also compiles and behaves inside a Unity
    /// Editor (2022.3+), which the dotnet runner cannot. Blocking waits on purpose: no dependency on async-test support of the
    /// installed test-framework version.
    /// </summary>
    public class SentomaruEditModeTests
    {
        private sealed class Recorder : INativeSentomaru
        {
            public readonly List<string> Calls = new List<string>();
            public bool Due;
            public Task<object> CallAsync(string method, IReadOnlyDictionary<string, object> args, CancellationToken cancellationToken = default)
            {
                Calls.Add(method);
                object reply = null;
                if (method == "reattestationDue") reply = Due;
                else if (method == "reattestIfDue") reply = (IReadOnlyDictionary<string, object>)new Dictionary<string, object> { ["kind"] = "completed" };
                return Task.FromResult(reply);
            }
        }

        [Test]
        public void ContractVersionIsTheOneThisBuildSpeaks() => Assert.AreEqual("hybrid-bridge-v1", SentomaruUnity.ContractVersion);

        [Test]
        public void InTheEditorEveryCallAnswersChannelErrorNamingThePlatform()
        {
            var native = SentomaruUnity.CreateNative();
            Assert.IsInstanceOf<UnsupportedPlatformNativeSentomaru>(native);
            var error = Assert.Throws<SentomaruException>(() => native.CallAsync("state", new Dictionary<string, object>()).GetAwaiter().GetResult());
            Assert.AreEqual("ChannelError", error.Code);
        }

        [Test]
        public void CapabilitiesSeparateAndroidIosAndTheEditor()
        {
            Assert.IsTrue(SentomaruCapabilities.IsSupportedOnRuntimePlatform("Android", "sealedLoad"));
            Assert.IsFalse(SentomaruCapabilities.IsSupportedOnRuntimePlatform("IPhonePlayer", "sealedLoad"));
            Assert.IsTrue(SentomaruCapabilities.IsSupportedOnRuntimePlatform("IPhonePlayer", "sign"));
            Assert.IsFalse(SentomaruCapabilities.IsSupportedOnRuntimePlatform("OSXEditor", "sign"));
        }

        [Test]
        public void ReattestationIsANoOpOnIos()
        {
            var native = new Recorder();
            var result = SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(native), "IPhonePlayer").GetAwaiter().GetResult();
            Assert.AreEqual(ReattestationOutcome.Unsupported, result.Outcome);
            Assert.IsEmpty(native.Calls);
        }

        [Test]
        public void ReattestationRunsOnAndroidOnlyWhenDue()
        {
            var notDue = new Recorder { Due = false };
            Assert.AreEqual(ReattestationOutcome.NotDue, SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(notDue), "Android").GetAwaiter().GetResult().Outcome);
            var due = new Recorder { Due = true };
            Assert.AreEqual(ReattestationOutcome.Ran, SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(due), "Android").GetAwaiter().GetResult().Outcome);
            CollectionAssert.AreEqual(new[] { "reattestationDue", "reattestIfDue" }, due.Calls);
        }

        [Test]
        public void ReattestationDescribeNamesTheOutcomeWithoutCopyingTheResult()
        {
            Assert.AreEqual("outcome=completed", SentomaruReattestation.Describe(new Dictionary<string, object>
            {
                ["outcome"] = "completed",
                ["result"] = new Dictionary<string, object> { ["installationId"] = "SECRET-ID", ["attestationReason"] = "text" },
            }));
            Assert.AreEqual("outcome=notNow reason=MinInterval", SentomaruReattestation.Describe(new Dictionary<string, object> { ["outcome"] = "notNow", ["reason"] = "MinInterval", ["retryAfterMs"] = 5000L }));
            Assert.AreEqual("outcome=refused code=ChallengeExpired status=0", SentomaruReattestation.Describe(new Dictionary<string, object> { ["outcome"] = "refused", ["code"] = "ChallengeExpired", ["status"] = 0 }));
            Assert.AreEqual("outcome=unknown", SentomaruReattestation.Describe(new Dictionary<string, object>()));
            Assert.AreEqual("outcome=unknown", SentomaruReattestation.Describe(null));
            Assert.AreEqual("outcome=unknown", SentomaruReattestation.Describe(new Dictionary<string, object> { ["outcome"] = "other" }));
        }

        [Test]
        public void SignedRequestHeadersRefuseAnInvalidNativeHeader()
        {
            var set = new List<string>();
            SignedRequestHeaders.Apply(new Dictionary<string, string> { ["signature"] = "sig=:abc:" }, (n, v) => set.Add(n + "=" + v));
            CollectionAssert.AreEqual(new[] { "signature=sig=:abc:" }, set);
            Assert.Throws<SentomaruException>(() => SignedRequestHeaders.Apply(new Dictionary<string, string> { ["bad name"] = "x" }, (n, v) => { }));
            Assert.Throws<SentomaruException>(() => SignedRequestHeaders.Apply(new Dictionary<string, string> { ["x"] = "a\r\nb" }, (n, v) => { }));
            Assert.Throws<SentomaruException>(() => SignedRequestHeaders.FromReply(new Dictionary<string, object> { ["x"] = 1 }));
        }

        [Test]
        public void IosDeploymentTargetNeverLowersAndRaisesToFifteen()
        {
            Assert.AreEqual("15.0", IosDeploymentTarget.AtLeastMinimum("12.0"));
            Assert.AreEqual("15.0", IosDeploymentTarget.AtLeastMinimum(null));
            Assert.AreEqual("16.4", IosDeploymentTarget.AtLeastMinimum("16.4"));
        }

        [Test]
        public void AndroidMinSdkBelow28IsRefused()
        {
            Assert.IsNotNull(AndroidRequirements.CheckMinSdk(25));
            Assert.IsNull(AndroidRequirements.CheckMinSdk(28));
        }

        private sealed class SigningFake : INativeSentomaru
        {
            public IReadOnlyDictionary<string, object> SignArgs;
            public Task<object> CallAsync(string method, IReadOnlyDictionary<string, object> args, CancellationToken cancellationToken = default)
            {
                if (method == "sign")
                {
                    SignArgs = args;
                    return Task.FromResult<object>(new Dictionary<string, object> { ["signature"] = "sig1=:abc:", ["signature-input"] = "sig1=(\"@method\")" });
                }
                if (method == "collectSignalsSnapshot")
                    return Task.FromResult<object>(new Dictionary<string, object>
                    {
                        ["collectedAt"] = "2026-11-04T20:00:00Z", ["durationMs"] = 3L, ["observations"] = new List<object>(),
                    });
                return Task.FromResult<object>(null);
            }
        }

        [Test]
        public void SignAsyncSignsTheUploadedBytesAndPutsTheHeadersOnTheRealUnityWebRequest()
        {
            var fake = new SigningFake();
            var bytes = new byte[] { 1, 2, 3 };
            using (var request = new UnityWebRequest("https://api.example.invalid/play", UnityWebRequest.kHttpVerbPOST))
            {
                request.uploadHandler = new UploadHandlerRaw(bytes);
                SentomaruUnityWebRequest.SignAsync(new SentomaruSdk(fake), request, "play.start").GetAwaiter().GetResult();
                Assert.AreEqual("sig1=:abc:", request.GetRequestHeader("signature"));
                Assert.AreEqual("sig1=(\"@method\")", request.GetRequestHeader("signature-input"));
                Assert.IsNull(request.GetRequestHeader("x-sentomaru-signals"));
            }
            Assert.AreEqual("POST", fake.SignArgs["method"]);
            Assert.AreEqual("https://api.example.invalid/play", fake.SignArgs["targetUri"]);
            Assert.AreEqual("play.start", fake.SignArgs["operation"]);
        }

        [Test]
        public void SignAsyncWithSignalsSendsTheSignalsHeaderAndSignsIt()
        {
            var fake = new SigningFake();
            using (var request = new UnityWebRequest("https://api.example.invalid/play", UnityWebRequest.kHttpVerbGET))
            {
                SentomaruUnityWebRequest.SignAsync(new SentomaruSdk(fake), request, "play.start", includeSignals: true).GetAwaiter().GetResult();
                var header = request.GetRequestHeader("x-sentomaru-signals");
                StringAssert.StartsWith("{\"catalogVersion\":", header);
                var optional = (IReadOnlyDictionary<string, string>)fake.SignArgs["optional"];
                Assert.AreEqual(header, optional["x-sentomaru-signals"]);
            }
        }
    }
}
