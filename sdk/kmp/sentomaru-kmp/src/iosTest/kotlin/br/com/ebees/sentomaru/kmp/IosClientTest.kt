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
}
