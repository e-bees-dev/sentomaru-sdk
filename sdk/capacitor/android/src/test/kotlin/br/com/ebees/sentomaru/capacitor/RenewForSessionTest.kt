package br.com.ebees.sentomaru.capacitor

import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.hybrid.SentomaruBridge
import br.com.ebees.sentomaru.sdk.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64

/**
 * LIFE-02: what `renewSession` does with the optional `expectedSessionId` (the session of the request the consumer answered
 * `session-expired` about). The same bridge core serves Flutter, React Native, Capacitor and Cordova. Another grant now
 * (logout, account switch) means nothing is marked, renewed or sent: `Cancelled`.
 */
class RenewForSessionTest {
    private val session = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    private val older = "dddddddd-eeee-4fff-8000-111111111111"
    private val keyId = "11111111-2222-4333-8444-555555555555"

    private class Store : InstallationStore {
        var record: InstallationRecord? = null
        override fun read() = record
        override fun write(record: InstallationRecord?) { this.record = record }
    }

    private class Keys : InstallationKeys {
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

    private fun enrolled(): SentomaruClient {
        val cfg = SentomaruConfig("org", "app", "hml", setOf("api.example.test"), "https://api.example.test/enroll",
            renewalUrl = "https://api.example.test/sessions")
        return SentomaruClient(cfg, Keys(), Store()).also {
            it.enroll(EnrollmentChallenge(keyId, Base64.getEncoder().encodeToString(ByteArray(32) { 1 }), ByteArray(32) { 2 },
                Instant.now().plusSeconds(300))) { EnrollmentGrant(session, keyId, session, "hardware", "verified") }
        }
    }

    @Test fun anOlderSessionIsCancelledBeforeAnythingIsSentOrMarked() {
        val c = enrolled()
        var sent = false
        val e = assertThrows(SentomaruException::class.java) {
            SentomaruBridge.renewForSession(c, older) { sent = true; RenewedGrant(session, keyId, older, 600) }
        }
        assertEquals("Cancelled", e.error.code)
        assertFalse(sent)
        assertEquals(session, c.sessionId())
        assertFalse(c.needsRenewal())
    }

    @Test fun theCurrentSessionOrNoneStillRenews() {
        assertEquals(older, SentomaruBridge.renewForSession(enrolled(), session) { RenewedGrant(session, keyId, older, 600) }.sessionId)
        assertEquals(older, SentomaruBridge.renewForSession(enrolled(), null) { RenewedGrant(session, keyId, older, 600) }.sessionId)
    }
}
