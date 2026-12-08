package br.com.ebees.sentomaru.kmp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class SignalsHeaderTest {
    private fun obs(id: String, state: String, data: Map<String, String> = emptyMap(), at: String = "2026-11-24T10:00:00.5Z") =
        SignalObservation(id, "1.0.0", state, "client_observed", at, data)

    @Test
    fun encodesFixedOrderCapitalStateSortedDetailAndMillisecondInstants() {
        val snap = SignalsSnapshot("2026-11-24T10:00:00.123456Z", 42, listOf(obs("a.b", "not_detected", mapOf("z" to "1", "a" to "2"))))
        assertEquals(
            "{\"catalogVersion\":\"1.22.0\",\"collectedAt\":\"2026-11-24T10:00:00.123Z\",\"durationMs\":42,\"observations\":[" +
                "{\"capabilityId\":\"a.b\",\"version\":\"1.0.0\",\"state\":\"NOT_DETECTED\",\"source\":\"client_observed\"," +
                "\"observedAt\":\"2026-11-24T10:00:00.500Z\",\"detail\":{\"a\":\"2\",\"z\":\"1\"}}]}",
            SignalsHeader.encode(snap),
        )
    }

    @Test
    fun escapesQuotesBackslashNonAsciiAndControlCharacters() {
        val snap = SignalsSnapshot("2026-11-24T10:00:00Z", -5, listOf(obs("x", "detected", mapOf("k" to "a\"b\\c\u00e9\nd\u007f"))))
        val v = SignalsHeader.encode(snap)
        assertTrue(v.contains("\"detail\":{\"k\":\"a\\\"b\\\\c\\u00e9\\u000a" + "d\\u007f\"}"), v)
        assertTrue(v.contains("\"durationMs\":0,"), v)
    }

    @Test
    fun rejectsUnknownStateAndNonUtcInstant_neverCutsLongValues() {
        assertEquals("ChannelError", assertFailsWith<SentomaruException> { SignalsHeader.encode(SignalsSnapshot("2026-11-24T10:00:00Z", 0, listOf(obs("x", "weird")))) }.code)
        assertEquals("ChannelError", assertFailsWith<SentomaruException> { SignalsHeader.encode(SignalsSnapshot("2026-11-24T10:00:00+01:00", 0, emptyList())) }.code)
        val big = SignalsSnapshot("2026-11-24T10:00:00Z", 0, List(40) { obs("id.$it", "detected", mapOf("k" to "v".repeat(100))) })
        assertEquals("InvalidRequest:HEADER_VALUE", assertFailsWith<SentomaruException> { SignalsHeader.encode(big) }.code)
    }

    private class FakeClient(val snapshot: SignalsSnapshot) : SentomaruClient {
        var signedOptional: Map<String, String>? = null
        var args: Pair<Boolean, List<String>?>? = null
        override suspend fun state() = InstallationState.Enrolled
        override suspend fun enroll(challenge: EnrollmentChallenge, requiresHardware: Boolean) = error("unused")
        override suspend fun rotate(challenge: EnrollmentChallenge, requiresHardware: Boolean) = error("unused")
        override suspend fun sign(method: String, targetUri: String, operation: String, body: ByteArray?, optionalHeaders: Map<String, String>): SignedMessage {
            signedOptional = optionalHeaders
            return SignedMessage(mapOf("x-sentomaru-signature" to "sig"))
        }
        override suspend fun renewSession(expectedSessionId: String?) = error("unused")
        override suspend fun sessionId() = null
        override suspend fun reset() {}
        override suspend fun collectSignals() = emptyList<SignalObservation>()
        override suspend fun collectSignalsSnapshot(rasp: Boolean, expectedSignerDigests: List<String>?): SignalsSnapshot {
            args = rasp to expectedSignerDigests
            return snapshot
        }
    }

    @Test
    fun signWithSignalsPutsTheHeaderInOptionalAndReturnsIt() = runTest {
        val client = FakeClient(SignalsSnapshot("2026-11-24T10:00:00Z", 1, listOf(obs("x", "unknown"))))
        val out = client.signWithSignals("GET", "https://h/x", "op", optionalHeaders = mapOf("x-a" to "1"), rasp = true, expectedSignerDigests = listOf("ab"))
        val header = out.headers.getValue(SignalsHeader.NAME)
        assertEquals(header, client.signedOptional?.get(SignalsHeader.NAME))
        assertEquals("1", client.signedOptional?.get("x-a"))
        assertEquals("sig", out.headers["x-sentomaru-signature"])
        assertEquals(true to listOf("ab"), client.args)
    }

    @Test
    fun signWithSignalsRefusesCallerOwnHeaderBeforeCollecting() = runTest {
        val client = FakeClient(SignalsSnapshot("2026-11-24T10:00:00Z", 1, emptyList()))
        val e = assertFailsWith<SentomaruException> { client.signWithSignals("GET", "https://h/x", "op", optionalHeaders = mapOf("X-Sentomaru-Signals" to "x")) }
        assertEquals("InvalidRequest:HEADER_NAME", e.code)
        assertEquals(null, client.args)
    }
}
