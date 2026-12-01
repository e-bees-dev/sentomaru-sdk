package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.hybrid.EnrollmentTransport
import br.com.ebees.sentomaru.sdk.ReattestationCompleted
import br.com.ebees.sentomaru.sdk.ReattestationNotNow
import br.com.ebees.sentomaru.sdk.ReattestationRefused
import br.com.ebees.sentomaru.sdk.ReattestationResult
import br.com.ebees.sentomaru.sdk.ReattestationWait
import br.com.ebees.sentomaru.sdk.SentomaruReattestation
import java.time.Duration
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import br.com.ebees.sentomaru.sdk.SentomaruClient as NativeClient

class ReattestationTest {
    private val common = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")
    private val routes = AndroidReattestationConfig("https://consumer.example/reattest/challenge", "https://consumer.example/reattest")

    private fun client(configured: Boolean): SentomaruClient {
        val native = NativeClient(common.toNative(), NoKeys, MemoryStore())
        // The JVM stub of Looper cannot answer "am I on the main thread?"; on a device the default does.
        val r = if (configured) SentomaruReattestation(native, routes.challengeUrl, routes.submitUrl, onMainThread = { false }) else null
        return AndroidSentomaruClient(native, EnrollmentTransport(setOf("consumer.example")), { emptyList() }, reattestation = r)
    }

    @Test fun commonCodeFindsTheCapabilityWithAsCast() {
        assertIs<ReattestationCapable>(client(true))
    }

    @Test fun withoutRoutesEveryCallIsInvalidRequestParams() = runTest {
        val c = client(false) as ReattestationCapable
        assertEquals("InvalidRequest:PARAMS", assertFailsWith<SentomaruException> { c.reattestationDue() }.code)
        assertEquals("InvalidRequest:PARAMS", assertFailsWith<SentomaruException> { c.reattestIfDue() }.code)
        assertEquals("InvalidRequest:PARAMS", assertFailsWith<SentomaruException> { c.reattest() }.code)
    }

    @Test fun freshInstallationIsDueButNotEnrolledSoItStopsLocally() = runTest {
        val c = client(true) as ReattestationCapable
        assertTrue(c.reattestationDue())
        assertEquals("NotEnrolled", assertFailsWith<SentomaruException> { c.reattestIfDue() }.code) // the native code, nothing sent
    }

    @Test fun aRouteOutsideTheAllowlistIsConfigurationError() {
        val native = NativeClient(common.toNative(), NoKeys, MemoryStore())
        val bad = AndroidReattestationConfig("https://elsewhere.example/c", "https://consumer.example/s")
        assertEquals("ConfigurationError", assertFailsWith<SentomaruException> { bad.toNative(native) }.code)
        val http = AndroidReattestationConfig("http://consumer.example/c", "https://consumer.example/s")
        assertEquals("ConfigurationError", assertFailsWith<SentomaruException> { http.toNative(native) }.code)
        val zero = AndroidReattestationConfig(routes.challengeUrl, routes.submitUrl, 0)
        assertEquals("ConfigurationError", assertFailsWith<SentomaruException> { zero.toNative(native) }.code)
    }

    @Test fun nativeOutcomesMapToTheCommonOnes() {
        val at = Instant.parse("2026-11-26T10:00:00Z")
        val done = ReattestationCompleted(ReattestationResult("i", "c", at, "hardware", "verified", null, "match", null, "match", "ok", false)).toCommon()
        val c = assertIs<ReattestationOutcome.Completed>(done)
        assertEquals("2026-11-26T10:00:00Z", c.reattestedAt)
        assertEquals("verified", c.attestationStatus)
        assertNull(c.attestationReason)
        assertEquals("ok", c.appIdentityReason)
        val notNow = assertIs<ReattestationOutcome.NotNow>(ReattestationNotNow(ReattestationWait.RATE_LIMITED, Duration.ofSeconds(90)).toCommon())
        assertEquals("RATE_LIMITED", notNow.reason)
        assertEquals(90_000, notNow.retryAfterMs)
        val refused = assertIs<ReattestationOutcome.Refused>(ReattestationRefused("session-expired", 403).toCommon())
        assertEquals("session-expired", refused.code)
        assertEquals(403, refused.status)
    }
}
