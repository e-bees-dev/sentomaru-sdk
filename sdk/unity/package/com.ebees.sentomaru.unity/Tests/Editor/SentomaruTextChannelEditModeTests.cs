using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using NUnit.Framework;
using Sentomaru.Hybrid;
using Sentomaru.Unity;

namespace Sentomaru.Unity.Tests
{
    /// <summary>
    /// EditMode tests of the whole text channel (facade -> BridgeEnvelope -> TextJson -> a fake transport that answers JSON exactly as the
    /// native bridges do), inside a Unity Editor: reattestation, sealed*, the error codes and the signals path. The same cases run
    /// without Unity in sdk/dotnet/Sentomaru.Hybrid.Unity.Tests; these show they also hold on Unity's Mono/C# 9.
    /// </summary>
    public class SentomaruTextChannelEditModeTests
    {
        private static SentomaruSdk Sdk(Func<string, string, string> reply, List<string> seen = null)
            => new SentomaruSdk(new TextChannelNativeSentomaru((method, args, timeout) => { if (seen != null) seen.Add(method + " " + args); return reply(method, args); }));

        private static T Run<T>(Task<T> task) => task.GetAwaiter().GetResult();
        private static SentomaruException Fails(Func<Task> action) => Assert.Throws<SentomaruException>(() => action().GetAwaiter().GetResult());

        // --- sealed* ---------------------------------------------------------------------------------------------------------------

        [Test]
        public void SealedLoadTurnsCanonicalBase64IntoBytes()
        {
            var bytes = Run(Sdk((m, a) => "{\"value\":\"AQID\"}").SealedLoadAsync("k"));
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, bytes);
        }

        [Test]
        public void SealedLoadRefusesBase64ThatIsNotCanonical()
        {
            foreach (var bad in new[] { "AQID\\n", "AQI", "AQJ=", "A Q I D" })
            {
                var error = Fails(() => Sdk((m, a) => "{\"value\":\"" + bad + "\"}").SealedLoadAsync("k"));
                Assert.AreEqual("ChannelError", error.Code, bad);
            }
        }

        [Test]
        public void SealedStringAndSealedConfigureCrossTheChannelAndOmittedOptionsGoAsNull()
        {
            var seen = new List<string>();
            var sdk = Sdk((m, a) => m == "sealedString" ? "{\"value\":\"hello\"}" : "{\"value\":null}", seen);
            Assert.AreEqual("hello", Run(sdk.SealedStringAsync("greeting")));
            Run(sdk.SealedConfigureAsync().ContinueWith(t => { t.GetAwaiter().GetResult(); return 0; }));
            StringAssert.Contains("\"key\":\"greeting\"", seen[0]);
            StringAssert.Contains("\"allowPlainFallback\":null", seen[1]);
            StringAssert.Contains("\"plainStringsKey\":null", seen[1]);
        }

        [Test]
        public void WhereTheNativeSideDoesNotImplementSealedItsCodeReachesTheGameUnchanged()
        {
            foreach (var code in new[] { "Unimplemented", "NotImplemented", "ConfigurationError" })
            {
                var error = Fails(() => Sdk((m, a) => "{\"code\":\"" + code + "\",\"message\":\"x\"}").SealedStringAsync("k"));
                Assert.AreEqual(code, error.Code);
            }
        }

        // --- reattestation ---------------------------------------------------------------------------------------------------------

        [Test]
        public void ReattestationRunsThroughTheTextChannelOnAndroidAndPassesStrongBox()
        {
            var seen = new List<string>();
            var sdk = Sdk((m, a) => m == "reattestationDue" ? "{\"value\":true}" : "{\"value\":{\"kind\":\"completed\"}}", seen);
            var result = Run(SentomaruReattestation.RunIfDueAsync(sdk, "Android", strongBox: true));
            Assert.AreEqual(ReattestationOutcome.Ran, result.Outcome);
            Assert.AreEqual("completed", result.Reply["kind"]);
            Assert.AreEqual(2, seen.Count);
            StringAssert.StartsWith("reattestationDue", seen[0]);
            StringAssert.Contains("\"strongBox\":true", seen[1]);
        }

        [Test]
        public void ReattestationNotDueSendsNothing()
        {
            var seen = new List<string>();
            var result = Run(SentomaruReattestation.RunIfDueAsync(Sdk((m, a) => "{\"value\":false}", seen), "Android"));
            Assert.AreEqual(ReattestationOutcome.NotDue, result.Outcome);
            Assert.AreEqual(1, seen.Count);
        }

        [Test]
        public void ANativeFailureInsideReattestationPropagatesAndIsNotHiddenAsUnsupported()
        {
            var error = Fails(() => SentomaruReattestation.RunIfDueAsync(Sdk((m, a) => "{\"code\":\"NotInitialized\",\"message\":\"x\"}"), "Android"));
            Assert.AreEqual("NotInitialized", error.Code);
        }

        [Test]
        public void ReattestationOutcomeHasExactlyTheThreeDocumentedValues()
            => CollectionAssert.AreEquivalent(new[] { "Unsupported", "NotDue", "Ran" }, Enum.GetNames(typeof(ReattestationOutcome)));

        // --- error codes -----------------------------------------------------------------------------------------------------------

        [Test]
        public void AReplyThatIsNotAValueOrACodeIsAChannelErrorNeverADefault()
        {
            foreach (var reply in new[] { "{}", "not json", "{\"value\":1,\"code\":\"X\"}", "[]", "" })
            {
                var error = Fails(() => Sdk((m, a) => reply).StateAsync());
                Assert.AreEqual("ChannelError", error.Code, reply);
            }
        }

        [Test]
        public void AStableSdkCodeIsForwardedAsIs()
        {
            var error = Fails(() => Sdk((m, a) => "{\"code\":\"Unsupported:APP_ATTEST\",\"message\":\"x\"}").StateAsync());
            Assert.AreEqual("Unsupported:APP_ATTEST", error.Code);
        }

        [Test]
        public void StateAndSessionIdReadTheirTypes()
        {
            Assert.AreEqual("Enrolled", Run(Sdk((m, a) => "{\"value\":\"Enrolled\"}").StateAsync()));
            Assert.IsNull(Run(Sdk((m, a) => "{\"value\":null}").SessionIdAsync()));
            Assert.AreEqual("abc", Run(Sdk((m, a) => "{\"value\":\"abc\"}").SessionIdAsync()));
            Fails(() => Sdk((m, a) => "{\"value\":7}").StateAsync());
        }

        // --- signals ---------------------------------------------------------------------------------------------------------------

        private static string SnapshotReply(string state, string capability = "root_artifacts", string version = "1.0.0")
            => "{\"value\":{\"collectedAt\":\"2026-11-04T20:00:00Z\",\"durationMs\":3,\"observations\":[{\"capabilityId\":\"" + capability + "\",\"version\":\"" + version
               + "\",\"state\":\"" + state + "\",\"source\":\"client_observed\",\"observedAt\":\"2026-11-04T20:00:00Z\",\"data\":{\"b\":\"2\",\"a\":\"1\"}}]}}";

        [Test]
        public void EveryStateOfTheSignalEnumCrossesTheChannelAndLeavesTheHeaderInCapitals()
        {
            var wire = new Dictionary<string, string> { { "detected", "DETECTED" }, { "not_detected", "NOT_DETECTED" }, { "unknown", "UNKNOWN" }, { "unsupported", "UNSUPPORTED" }, { "error", "ERROR" } };
            Assert.AreEqual(wire.Count, Enum.GetNames(typeof(SignalState)).Length);
            foreach (var pair in wire)
            {
                var header = Run(Sdk((m, a) => SnapshotReply(pair.Key)).SignalsHeaderAsync());
                StringAssert.Contains("\"state\":\"" + pair.Value + "\"", header);
                StringAssert.Contains("\"detail\":{\"a\":\"1\",\"b\":\"2\"}", header); // keys sorted
            }
        }

        [Test]
        public void AnUnknownSignalStateIsAChannelError()
        {
            var error = Fails(() => Sdk((m, a) => SnapshotReply("maybe")).SignalsHeaderAsync());
            Assert.AreEqual("ChannelError", error.Code);
        }

        [Test]
        public void TheSignalsHeaderIsPrintableAsciiAndRefusesAnyoneElsesCopy()
        {
            var header = Run(Sdk((m, a) => SnapshotReply("detected")).SignalsHeaderAsync());
            foreach (var c in header) Assert.IsTrue(c >= ' ' && c <= '~', "non-printable in header");
            Assert.AreEqual(SignalsHeader.Name, "x-sentomaru-signals");
            var optional = new Dictionary<string, string> { { "X-Sentomaru-Signals", "forged" } };
            Assert.Throws<SentomaruException>(() => SignalsHeader.MergeOptional(optional, header));
            Assert.AreEqual(header, SignalsHeader.MergeOptional(null, header)[SignalsHeader.Name]);
        }

        [Test]
        public void CollectSignalsSnapshotSendsRaspAndTheExpectedDigestsAsGiven()
        {
            var seen = new List<string>();
            Run(Sdk((m, a) => SnapshotReply("unknown"), seen).CollectSignalsSnapshotAsync(rasp: true, expectedSignerDigests: new[] { "AA" }));
            StringAssert.Contains("\"rasp\":true", seen[0]);
            StringAssert.Contains("\"expectedSignerDigests\":[\"AA\"]", seen[0]);
        }
    }
}
