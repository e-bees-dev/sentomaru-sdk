package example

import br.com.ebees.sentomaru.kmp.EnrollmentChallenge
import br.com.ebees.sentomaru.kmp.EnrollmentGrant
import br.com.ebees.sentomaru.kmp.InstallationState
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruException
import br.com.ebees.sentomaru.kmp.SignalObservation
import br.com.ebees.sentomaru.kmp.SignalsSnapshot
import br.com.ebees.sentomaru.kmp.SignedMessage
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Runs a suspend block that never really suspends (the fake client answers at once): no coroutines library needed. */
private fun <T> runNow(block: suspend () -> T): T {
    var out: Result<T>? = null
    block.startCoroutine(Continuation(EmptyCoroutineContext) { out = it })
    return checkNotNull(out) { "the flow suspended" }.getOrThrow()
}

private class FakeClient(var current: InstallationState) : SentomaruClient {
    val calls = mutableListOf<String>()
    var signOperation: String? = null
    override suspend fun state(): InstallationState { calls += "state"; return current }
    override suspend fun enroll(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant {
        calls += "enroll"
        current = InstallationState.Enrolled
        return EnrollmentGrant("i", "k", "s", "software", "none")
    }
    override suspend fun rotate(challenge: EnrollmentChallenge, requiresHardware: Boolean) = error("unused")
    override suspend fun sign(method: String, targetUri: String, operation: String, body: ByteArray?, optionalHeaders: Map<String, String>): SignedMessage {
        calls += "sign"
        signOperation = operation
        if (current == InstallationState.KeyInvalidated) throw SentomaruException("KeyInvalidated")
        return SignedMessage(mapOf("x-sentomaru-signature" to "sig"))
    }
    override suspend fun renewSession(expectedSessionId: String?) = error("unused")
    override suspend fun sessionId() = null
    override suspend fun reset() {}
    override suspend fun collectSignals() = emptyList<SignalObservation>()
    override suspend fun collectSignalsSnapshot(rasp: Boolean, expectedSignerDigests: List<String>?) = SignalsSnapshot("2026-01-01T00:00:00Z", 0, emptyList())
}

private val challenge = EnrollmentChallenge("c", "t", ByteArray(0), 0)

class BindSessionFlowTest {
    @Test fun notEnrolledEnrollsThenSignsBindSession() {
        val client = FakeClient(InstallationState.NotEnrolled)
        val signed = runNow { enrollAndBindSession(client, challenge, "https://consumer.example/bind") }
        assertEquals(listOf("state", "enroll", "sign"), client.calls)
        assertEquals("bind_session", client.signOperation)
        assertEquals("sig", signed.headers["x-sentomaru-signature"])
    }

    @Test fun enrolledSignsWithoutEnrolling() {
        val client = FakeClient(InstallationState.Enrolled)
        runNow { enrollAndBindSession(client, challenge, "https://consumer.example/bind") }
        assertEquals(listOf("state", "sign"), client.calls)
    }

    @Test fun keyInvalidatedIsNotHiddenTheNativeCodeComesThrough() {
        val client = FakeClient(InstallationState.KeyInvalidated)
        val e = assertFailsWith<SentomaruException> { runNow { enrollAndBindSession(client, challenge, "https://consumer.example/bind") } }
        assertEquals("KeyInvalidated", e.code)
        assertEquals(listOf("state", "sign"), client.calls)
    }
}
