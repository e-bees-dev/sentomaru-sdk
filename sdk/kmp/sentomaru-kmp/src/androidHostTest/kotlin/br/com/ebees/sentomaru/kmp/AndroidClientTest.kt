package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.hybrid.EnrollmentTransport
import br.com.ebees.sentomaru.sdk.InstallationKeys
import br.com.ebees.sentomaru.sdk.InstallationRecord
import br.com.ebees.sentomaru.sdk.InstallationStore
import br.com.ebees.sentomaru.sdk.KeyMaterial
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import br.com.ebees.sentomaru.sdk.SentomaruClient as NativeClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig as NativeConfig

internal class MemoryStore : InstallationStore {
    var value: InstallationRecord? = null
    override fun read() = value
    override fun write(record: InstallationRecord?) { value = record }
}

/** An empty store touches no key. */
internal object NoKeys : InstallationKeys {
    override fun exists(alias: String) = false
    override fun generate(alias: String, challenge: ByteArray, strongBox: Boolean): KeyMaterial = error("unused")
    override fun material(alias: String): KeyMaterial = error("unused")
    override fun sign(alias: String, bytes: ByteArray): ByteArray = error("unused")
    override fun delete(alias: String) {}
    override fun deleteOwned(prefix: String) {}
}

class AndroidClientTest {
    private val common = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")

    private fun client(): SentomaruClient {
        val native = NativeClient(common.toNative(), NoKeys, MemoryStore())
        return AndroidSentomaruClient(native, EnrollmentTransport(setOf("consumer.example")), { emptyList() })
    }

    @Test fun freshInstallationIsNotEnrolled() = runTest {
        val c = client()
        assertEquals(InstallationState.NotEnrolled, c.state())
        assertNull(c.sessionId())
    }

    @Test fun signBeforeEnrollmentSurfacesTheNativeCode() = runTest {
        val e = assertFailsWith<SentomaruException> { client().sign("POST", "https://consumer.example/x", "op") }
        assertEquals("NotEnrolled", e.code)
    }

    @Test fun renewWithoutRenewalUrlIsInvalidRequestParams() = runTest {
        val e = assertFailsWith<SentomaruException> { client().renewSession() }
        assertEquals("InvalidRequest:PARAMS", e.code)
    }

    @Test fun resetOnAFreshInstallationIsHarmless() = runTest {
        val c = client()
        c.reset()
        assertEquals(InstallationState.NotEnrolled, c.state())
    }

    @Test fun malformedChallengeKeepsTheNativeCode() = runTest {
        val bad = EnrollmentChallenge("not-a-uuid", "x", ByteArray(32), 1L)
        val e = assertFailsWith<SentomaruException> { client().enroll(bad) }
        assertEquals("InvalidRequest:PARAMS", e.code)
    }

    @Test fun attestationChallengeOfTheWrongSizeIsInvalidRequestParamsLikeIos() = runTest {
        val bad = EnrollmentChallenge("00000000-0000-4000-8000-000000000000", "x", ByteArray(31), 1L)
        assertEquals("InvalidRequest:PARAMS", assertFailsWith<SentomaruException> { client().enroll(bad) }.code)
        assertEquals("InvalidRequest:PARAMS", assertFailsWith<SentomaruException> { client().rotate(bad) }.code)
    }

    @Test fun invalidConfigIsConfigurationError() {
        val e = assertFailsWith<SentomaruException> {
            SentomaruConfig("Bad Scope", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll").toNative()
        }
        assertEquals("ConfigurationError", e.code)
    }

    @Test fun nativeConfigKeepsTheCommonFields() {
        val n: NativeConfig = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll",
            rotationGracePeriodDays = 3, renewalUrl = "https://consumer.example/renew").toNative()
        assertEquals("https://consumer.example/renew", n.renewalUrl)
        assertEquals(3L, n.rotationGracePeriod.toDays())
    }

    /** Every KMP method is a method of the bridge contract: a new method is a change of the contract first. */
    @Test fun methodsAreAllInHybridBridgeV1() {
        val contract = File(System.getProperty("sentomaru.contracts.dir"), "sdk/hybrid-bridge-v1.json").readText()
        val names = Regex("\"name\":\\s*\"([A-Za-z]+)\"").findAll(contract).map { it.groupValues[1] }.toSet()
        val kmp = setOf("state", "enroll", "rotate", "sign", "renewSession", "sessionId", "reset", "collectSignals")
        assertTrue(names.containsAll(kmp), "missing from the contract: ${kmp - names}")
    }

    /** Decision 4: one version source. The KMP module wraps the native SDK of exactly this version. */
    @Test fun versionEqualsTheNativeSdkVersion() {
        fun version(path: String) = File(path).readLines().first { it.startsWith("sentomaru.sdkVersion=") }
        val dir = System.getProperty("sentomaru.contracts.dir")
        assertEquals(version("$dir/../sdk/android/gradle.properties"), version("$dir/../sdk/kmp/gradle.properties"))
    }

    private fun clientWith(snapshot: (Boolean, List<String>?) -> br.com.ebees.sentomaru.signals.SignalsSnapshot): SentomaruClient {
        val native = NativeClient(common.toNative(), NoKeys, MemoryStore())
        return AndroidSentomaruClient(native, EnrollmentTransport(setOf("consumer.example")), { emptyList() },
            snapshot = { o -> snapshot(o.rasp, o.expectedSignerDigests) })
    }

    /** Plano 44: the options object reaches the collector whole (session, screen and the app's threat lists). */
    @Test fun snapshotOptionsReachTheCollectorWhole() = runTest {
        var seen: SnapshotOptions? = null
        val native = NativeClient(common.toNative(), NoKeys, MemoryStore())
        val client = AndroidSentomaruClient(native, EnrollmentTransport(setOf("consumer.example")), { emptyList() },
            snapshot = { o -> seen = o; br.com.ebees.sentomaru.signals.SignalsSnapshot("1.15.0", "t", 0L, emptyList()) })
        val options = SnapshotOptions(rasp = true, session = true, screen = true,
            deviceThreat = DeviceThreatSignals(listOf("com.example.tool"), listOf("com.example.ime")))
        client.collectSignalsSnapshot(options)
        assertEquals(options, seen)
        client.collectSignalsSnapshot(true, null)  // the two-argument form is the same call with the three off
        assertEquals(SnapshotOptions(rasp = true), seen)
    }

    /** Plano 44: screen marks go to the shared marks of the hybrid core; a bad id or list is the app's configuration. */
    @Test fun screenMarksAndTheMalwareListFollowTheHybridCore() = runTest {
        val client = clientWith { _, _ -> error("unused") }
        val marks = br.com.ebees.sentomaru.hybrid.ScreenMarks.shared
        assertEquals("ConfigurationError", assertFailsWith<SentomaruException> { client.markScreen("Checkout!") }.code)
        client.markScreen("kmp_checkout", secure = false)
        assertTrue("kmp_checkout" in marks.markedIds())
        client.unmarkScreen("kmp_checkout")
        assertTrue("kmp_checkout" !in marks.markedIds())
        assertEquals("ConfigurationError", assertFailsWith<SentomaruException> { client.updateMalwareList("{}", ByteArray(4)) }.code)
    }

    /** Plano 44: the same groups, order and deadline budgets as the hybrid bridge's collector. */
    @Test fun threatGroupsAndBudgetsFollowTheBridge() {
        val threat = DeviceThreatSignals(listOf("com.example.tool"), emptyList())
        val base = signalsCollector(false, null).detectors.size
        assertEquals(base + 2, signalsCollector(false, null, session = true).detectors.size)
        assertEquals(base + 2, signalsCollector(false, null, screen = true).detectors.size)
        assertEquals(base + 6, signalsCollector(false, null, deviceThreat = threat).detectors.size)  // catalog 1.27.0: sms_app_untrusted (#914)
        assertNull(signalsCollector(false, null, session = true, deviceThreat = threat, screen = true).deadlineMs)
        val c = br.com.ebees.sentomaru.signals.SignalsCollector
        assertEquals(c.RASP_DEADLINE_MS + c.SESSION_BUDGET_MS + c.DEVICE_THREAT_BUDGET_MS + c.SCREEN_BUDGET_MS,
            signalsCollector(true, null, session = true, deviceThreat = threat, screen = true).deadlineMs)
    }

    @Test fun snapshotMapsTheNativeObservationsAndPassesTheArguments() = runTest {
        var seen: Pair<Boolean, List<String>?>? = null
        val native = br.com.ebees.sentomaru.signals.SignalsSnapshot("1.15.0", "2026-11-24T10:00:00.000Z", 42L, listOf(
            br.com.ebees.sentomaru.signals.SignalObservation("root_indicated", "1.0.0", br.com.ebees.sentomaru.signals.SignalState.NOT_DETECTED,
                "client_observed", "2026-11-24T10:00:00.000Z", mapOf("k" to "v"))))
        val snap = clientWith { rasp, digests -> seen = rasp to digests; native }.collectSignalsSnapshot(true, listOf("a".repeat(64)))
        assertEquals(true to listOf("a".repeat(64)), seen)
        assertEquals("2026-11-24T10:00:00.000Z", snap.collectedAt)
        assertEquals(42L, snap.durationMs)
        val o = snap.observations.single()
        assertEquals(listOf("root_indicated", "1.0.0", "not_detected", "client_observed"), listOf(o.capabilityId, o.version, o.state, o.source))
        assertEquals(mapOf("k" to "v"), o.data)
    }

    @Test fun snapshotDefaultsAreNoRaspAndNoDigests() = runTest {
        var seen: Pair<Boolean, List<String>?>? = null
        clientWith { rasp, digests -> seen = rasp to digests; br.com.ebees.sentomaru.signals.SignalsSnapshot("1.15.0", "t", 0L, emptyList()) }
            .collectSignalsSnapshot()
        assertEquals(false to null, seen)
    }

    @Test fun aRefusedDigestListIsConfigurationError() = runTest {
        val e = assertFailsWith<SentomaruException> {
            clientWith { _, _ -> throw IllegalArgumentException("not a sha-256") }.collectSignalsSnapshot(false, listOf("zz"))
        }
        assertEquals("ConfigurationError", e.code)
    }

    @Test fun anyOtherSnapshotFailureIsChannelError() = runTest {
        val e = assertFailsWith<SentomaruException> { clientWith { _, _ -> error("boom") }.collectSignalsSnapshot() }
        assertEquals("ChannelError", e.code)
    }

    @Test fun collectorDeadlinesFollowTheBridgeRule() {
        assertNull(signalsCollector(false, null).deadlineMs)
        assertNull(signalsCollector(false, listOf("a".repeat(64))).deadlineMs)  // digests alone never turn a frozen signal into a timeout
        assertEquals(br.com.ebees.sentomaru.signals.SignalsCollector.RASP_DEADLINE_MS, signalsCollector(true, null).deadlineMs)
        assertEquals(br.com.ebees.sentomaru.signals.SignalsCollector.RASP_DEADLINE_MS + br.com.ebees.sentomaru.signals.SignalsCollector.APP_INTEGRITY_BUDGET_MS,
            signalsCollector(true, listOf("a".repeat(64))).deadlineMs)
        val base = signalsCollector(false, null).detectors.size
        assertTrue(signalsCollector(true, null).detectors.size > base)
        assertEquals(base + 3, signalsCollector(false, listOf("a".repeat(64))).detectors.size)
    }

    @Test fun everyBooleanOfSnapshotOptionsReachesTheCollector() {
        fun ids(o: SnapshotOptions) = o.collector().detectors.map { it.capabilityId }.toSet()
        val base = ids(SnapshotOptions())
        assert("app_virtualized" !in base) { "off by default: $base" }
        assertEquals(base + "app_virtualized", ids(SnapshotOptions(virtualized = true)))
        for (on in listOf(SnapshotOptions(rasp = true), SnapshotOptions(session = true), SnapshotOptions(screen = true))) {
            assert(ids(on).size > base.size) { "$on" }
        }
    }
}
