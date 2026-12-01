package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.hybrid.EnrollmentTransport
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge
import br.com.ebees.sentomaru.sdk.EnrollmentGrant
import br.com.ebees.sentomaru.sdk.InstallationKeys
import br.com.ebees.sentomaru.sdk.KeyMaterial
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlinx.coroutines.test.runTest
import br.com.ebees.sentomaru.sdk.SentomaruClient as NativeClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig as NativeConfig

/**
 * LIFE-02: the session of the `session-expired` answer travels to the native client; a grant that is another one now
 * (logout, account switch) means nothing is marked, renewed or sent, and the call fails with `Cancelled`.
 */
class LateAnswerTest {
    private val session = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    private val keyId = "11111111-2222-4333-8444-555555555555"
    private val older = "dddddddd-eeee-4fff-8000-111111111111"

    private class JcaKeys : InstallationKeys {
        val keys = mutableMapOf<String, KeyPair>()
        override fun exists(alias: String) = keys.containsKey(alias)
        override fun generate(alias: String, challenge: ByteArray, strongBox: Boolean): KeyMaterial {
            keys[alias] = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            return material(alias)
        }
        override fun material(alias: String) = KeyMaterial(keys.getValue(alias).public.encoded, emptyList())
        override fun sign(alias: String, bytes: ByteArray): ByteArray =
            Signature.getInstance("SHA256withECDSAinP1363Format").run { initSign(keys.getValue(alias).private); update(bytes); sign() }
        override fun delete(alias: String) { keys.remove(alias) }
        override fun deleteOwned(prefix: String) { keys.keys.filter { it.startsWith(prefix) }.forEach { keys.remove(it) } }
    }

    private fun enrolled(): NativeClient {
        val cfg = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll",
            renewalUrl = "https://consumer.example/sessions")
        return NativeClient(cfg.toNative(), JcaKeys(), MemoryStore()).also {
            it.enroll(EnrollmentChallenge(keyId, Base64.getEncoder().encodeToString(ByteArray(32) { 1 }), ByteArray(32) { 2 },
                java.time.Instant.now().plusSeconds(300))) { EnrollmentGrant(session, keyId, session, "hardware", "verified") }
        }
    }

    @Test fun renewSessionForAnOlderSessionIsCancelledAndTouchesNothing() = runTest {
        val native = enrolled()
        val client = AndroidSentomaruClient(native, EnrollmentTransport(setOf("consumer.example")), { emptyList() })
        val e = assertFailsWith<SentomaruException> { client.renewSession(older) }
        assertEquals("Cancelled", e.code)
        assertEquals(session, native.sessionId())
        assertFalse(native.needsRenewal()) // not marked stale
    }
}
