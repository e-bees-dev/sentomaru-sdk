package br.com.ebees.sentomaru.kmp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinx.coroutines.test.runTest

/**
 * Kotlin/Native -> @objc facade -> Swift SDK, on the simulator. An unhosted test executable has no Keychain entitlement, so the
 * real storage answers `StorageUnavailable` (proved in the K1 probe): these tests prove the typed round trip and the code mapping,
 * not Keychain, Secure Enclave or App Attest.
 */
class IosClientTest {
    private val config = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")

    @Test fun invalidConfigurationIsConfigurationError() = runTest {
        val bad = SentomaruConfig("Bad Scope", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")
        val e = assertFailsWith<SentomaruException> { createSentomaruClient(bad, PlatformContext()).state() }
        assertEquals("ConfigurationError", e.code)
    }

    @Test fun storageCodeCrossesBackAsTheStableCode() = runTest {
        val e = assertFailsWith<SentomaruException> { createSentomaruClient(config, PlatformContext()).state() }
        assertEquals("StorageUnavailable", e.code)
    }

    @Test fun requiresHardwareIsRefusedOnIos() = runTest {
        val challenge = EnrollmentChallenge("11111111-1111-4111-8111-111111111111", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            ByteArray(32) { 2 }, 4_000_000_000_000L)
        val e = assertFailsWith<SentomaruException> { createSentomaruClient(config, PlatformContext()).enroll(challenge, requiresHardware = true) }
        assertEquals("InvalidRequest:PARAMS", e.code)
    }

    // kmp-api-v1 1.1 (w221-4): reattestation and `nativeHook` through the Kotlin/Native client (no Keychain, no App Attest, no server here).

    @Test fun everyIosClientIsReattestationCapableAndWithoutRoutesAnswersInvalidRequestParams() = runTest {
        val client = createSentomaruClient(config, PlatformContext()) as ReattestationCapable
        for (call in listOf<suspend () -> Unit>({ client.reattestationDue() }, { client.reattestIfDue() }, { client.reattest() })) {
            assertEquals("InvalidRequest:PARAMS", assertFailsWith<SentomaruException> { call() }.code)
        }
    }

    @Test fun reattestationRoutesAreCheckedByTheCore() = runTest {
        val bad = IosReattestationConfig("http://consumer.example/c", "https://consumer.example/s")
        val e = assertFailsWith<SentomaruException> { (createSentomaruClient(config, PlatformContext(), bad) as ReattestationCapable).reattestationDue() }
        assertEquals("ConfigurationError", e.code)
        val zero = IosReattestationConfig("https://consumer.example/c", "https://consumer.example/s", minIntervalSeconds = 0)
        val z = assertFailsWith<SentomaruException> { createSentomaruClient(config, PlatformContext(), zero).sessionId() }
        assertEquals("ConfigurationError", z.code)
    }

    @Test fun withRoutesReattestationIsDue() = runTest {
        val routes = IosReattestationConfig("https://consumer.example/c", "https://consumer.example/s", minIntervalSeconds = 3600)
        assertEquals(true, (createSentomaruClient(config, PlatformContext(), routes) as ReattestationCapable).reattestationDue())
    }

    @Test fun nativeHookIsOptIn() = runTest {
        val client = createSentomaruClient(config, PlatformContext())
        val without = client.collectSignalsSnapshot(SnapshotOptions()).observations.map { it.capabilityId }
        val with = client.collectSignalsSnapshot(SnapshotOptions(nativeHook = true)).observations.map { it.capabilityId }
        assertEquals(false, "native_hook_indicated" in without)
        assertEquals(true, "native_hook_indicated" in with)
    }
}
