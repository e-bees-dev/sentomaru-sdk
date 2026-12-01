package br.com.ebees.sentomaru.sdk.transport

import br.com.ebees.sentomaru.core.*
import br.com.ebees.sentomaru.sdk.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/**
 * LIFE-02: an answer that arrives after a logout or an account switch (the request was signed with the previous grant)
 * must not rewrite the binding of the account now on the device: no stale mark, no renewal, no resend, and a late
 * enrollment or renewal answer is dropped (`Cancelled`). Offline: a local TLS server stands in for the consumer.
 */
/** A store that tells the test when a record was written (to play "the account changes right after the renewal"). */
class HookStore : InstallationStore {
    var record: InstallationRecord? = null
    var onWrite: ((InstallationRecord?) -> Unit)? = null
    override fun read() = record
    override fun write(record: InstallationRecord?) { this.record = record; onWrite?.invoke(record) }
}

class LateAnswerLifecycleTest {
    private val now = Instant.parse("2026-10-09T10:00:00Z")
    private val clock = Clock.fixed(now, ZoneOffset.UTC)
    private val sessionA = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    private val sessionB = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
    private val keyA = "11111111-2222-4333-8444-555555555555"
    private val keyB = "22222222-3333-4444-8555-666666666666"

    private lateinit var server: MockWebServer
    private lateinit var host: String
    private lateinit var config: SentomaruConfig
    private lateinit var store: HookStore
    private lateinit var client: SentomaruClient

    @Before fun setUp() {
        server = MockWebServer()
        server.useHttps(TestTls.sslContext.socketFactory, false)
        server.start()
        host = server.hostName
        config = SentomaruConfig("org", "app", "hml", setOf(host), "https://$host:${server.port}/enroll",
            renewalUrl = "https://$host:${server.port}/sessions")
        store = HookStore()
        client = SentomaruClient(config, TestJcaKeys(), store, clock)
        enroll(keyA, sessionA)
    }

    @After fun tearDown() { server.shutdown() }

    private fun challenge(keyId: String) = EnrollmentChallenge(keyId,
        Base64.getEncoder().encodeToString(ByteArray(32) { 1 }), ByteArray(32) { 2 }, now.plusSeconds(300))

    private fun enroll(keyId: String, session: String) {
        client.enroll(challenge(keyId)) { EnrollmentGrant(session, keyId, session, "hardware", "verified") }
    }

    private fun accountSwitch() {
        client.reset()
        enroll(keyB, sessionB)
    }

    private fun http() = OkHttpClient.Builder().sslSocketFactory(TestTls.sslContext.socketFactory, TestTls.trustManager)
        .hostnameVerifier { _, _ -> true }.addSentomaru(client).build()

    private fun business() = Request.Builder().url("https://$host:${server.port}/api/demandas")
        .header("x-sentomaru-operation", "submit")
        .post("{\"id\":1}".toRequestBody("application/json".toMediaType())).build()

    @Test fun aStaleMarkFromAnOlderSessionIsIgnoredAndTheCurrentOneStillWorks() {
        accountSwitch()
        val before = store.record
        client.markGrantStale(sessionA) // the late answer of account A
        assertFalse(client.needsRenewal())
        assertSame(before, store.record) // nothing was written
        assertEquals(sessionB, client.sessionId())
        client.markGrantStale(sessionB) // an answer about the current grant still marks it
        assertTrue(client.needsRenewal())
        client.markGrantStale() // the unqualified form keeps working
    }

    @Test fun aLateSessionExpiredAfterAnAccountSwitchRenewsNothingAndRewritesNothing() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                // The answer is "late": the user switched account while the request was on the wire.
                if (request.path == "/api/demandas") accountSwitch()
                return MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
            }
        }
        val response = http().newCall(business()).execute()
        assertEquals(403, response.code) // goes back to the caller of the old account's request
        response.close()
        assertEquals(1, server.requestCount) // no renewal, no resend
        assertEquals(sessionB, client.sessionId())
        assertEquals(keyB, store.record!!.grant!!.keyId)
        assertFalse(client.needsRenewal()) // account B's grant was not marked stale
    }

    @Test fun aLateSessionExpiredAfterLogoutDoesNotRecreateAGrant() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                if (request.path == "/api/demandas") client.reset()
                return MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
            }
        }
        val response = http().newCall(business()).execute()
        assertEquals(403, response.code)
        response.close()
        assertEquals(1, server.requestCount)
        assertNull(store.record) // the logout stays a logout
        assertEquals(InstallationState.NotEnrolled, client.state())
    }

    @Test fun anAnswerForTheCurrentSessionStillRenewsOnceAndResends() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when {
                request.path == "/sessions" -> MockResponse().setResponseCode(200).setBody(
                    "{\"installationId\":\"$sessionA\",\"keyId\":\"$keyA\",\"sessionId\":\"$sessionB\"," +
                        "\"expiresAt\":\"2026-10-09T10:20:00+00:00\",\"ttlSeconds\":600}")
                request.getHeader("x-sentomaru-session") == sessionA ->
                    MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
                else -> MockResponse().setResponseCode(200)
            }
        }
        val response = http().newCall(business()).execute()
        assertEquals(200, response.code)
        response.close()
        assertEquals(3, server.requestCount) // business, renewal, resend
        assertEquals(sessionB, client.sessionId())
    }

    @Test fun aLateRenewalAnswerAfterLogoutIsDropped() {
        val error = assertThrows(SentomaruException::class.java) {
            client.markGrantStale()
            client.renew { client.reset(); RenewedGrant(sessionA, keyA, sessionB, 600) }
        }
        assertEquals("Cancelled", error.error.code)
        assertNull(store.record)
    }

    @Test fun aLateEnrollmentAnswerAfterLogoutIsDroppedAndTheNextAccountEnrollsCleanly() {
        client.reset()
        val error = assertThrows(SentomaruException::class.java) {
            client.enroll(challenge(keyB)) { client.reset(); EnrollmentGrant(sessionB, keyB, sessionB, "hardware", "verified") }
        }
        assertEquals("Cancelled", error.error.code)
        assertNull(store.record)
        enroll(keyA, sessionA)
        assertEquals(sessionA, client.sessionId())
    }

    private val opener = SentomaruUrlConnection.Opener { url ->
        (url.openConnection() as HttpURLConnection).also {
            if (it is HttpsURLConnection) {
                it.sslSocketFactory = TestTls.sslContext.socketFactory
                it.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
            }
            it.connectTimeout = 5_000
            it.readTimeout = 5_000
        }
    }

    private fun urlPost(): HttpURLConnection = SentomaruUrlConnection.send(client, null, "POST",
        URL("https://$host:${server.port}/api/demandas"), "{\"id\":1}".toByteArray(),
        mapOf("x-sentomaru-operation" to "submit"), null, opener)

    @Test fun urlConnectionLateSessionExpiredAfterAnAccountSwitchRenewsNothingAndRewritesNothing() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                if (request.path == "/api/demandas") accountSwitch()
                return MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
            }
        }
        val conn = urlPost()
        assertEquals(403, conn.responseCode)
        conn.disconnect()
        assertEquals(1, server.requestCount)
        assertEquals(sessionB, client.sessionId())
        assertEquals(keyB, store.record!!.grant!!.keyId)
        assertFalse(client.needsRenewal())
    }

    @Test fun urlConnectionSessionExpiredForTheCurrentSessionStillRenewsOnceAndResends() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when {
                request.path == "/sessions" -> MockResponse().setResponseCode(200).setBody(
                    "{\"installationId\":\"$sessionA\",\"keyId\":\"$keyA\",\"sessionId\":\"$sessionB\"," +
                        "\"expiresAt\":\"2026-10-09T10:20:00+00:00\",\"ttlSeconds\":600}")
                request.getHeader("x-sentomaru-session") == sessionA ->
                    MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
                else -> MockResponse().setResponseCode(200)
            }
        }
        val conn = urlPost()
        assertEquals(200, conn.responseCode)
        conn.disconnect()
        assertEquals(3, server.requestCount)
        assertEquals(sessionB, client.sessionId())
    }

    private fun renewalOk() = MockResponse().setResponseCode(200).setBody(
        "{\"installationId\":\"$sessionA\",\"keyId\":\"$keyA\",\"sessionId\":\"cccccccc-dddd-4eee-8fff-000000000000\"," +
            "\"expiresAt\":\"2026-10-09T10:20:00+00:00\",\"ttlSeconds\":600}")

    /** The account switches right after the renewal was stored (same thread, inside the client lock: deterministic). */
    private fun switchRightAfterTheRenewalIsStored() {
        var armed = true
        store.onWrite = { written ->
            if (armed && written?.grant?.sessionId == "cccccccc-dddd-4eee-8fff-000000000000") {
                armed = false
                accountSwitch()
            }
        }
    }

    private fun expiredThenRenewal() = object : Dispatcher() {
        override fun dispatch(request: RecordedRequest): MockResponse = when {
            request.path == "/sessions" -> renewalOk()
            request.getHeader("x-sentomaru-session") == sessionA -> MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
            else -> MockResponse().setResponseCode(200)
        }
    }

    @Test fun renewalForAnOlderSessionIsRefusedUnderTheLockAndSendsNothing() {
        accountSwitch() // between the caller's session check and renew
        var sent = false
        val error = assertThrows(SentomaruException::class.java) {
            client.renew(expectedSession = sessionA) { sent = true; RenewedGrant(sessionB, keyB, sessionA, 600) }
        }
        assertEquals("Cancelled", error.error.code)
        assertFalse(sent)
        assertEquals(sessionB, client.sessionId())
    }

    @Test fun signForAnOlderSessionIsRefused() {
        accountSwitch()
        val error = assertThrows(SentomaruException::class.java) {
            client.sign("POST", "https://$host:${server.port}/api/x", "submit", ByteArray(0), expectedSession = sessionA)
        }
        assertEquals("Cancelled", error.error.code)
    }

    @Test fun anAccountSwitchRightAfterTheRenewalNeverResendsTheOldRequestUnderTheNewGrant() {
        server.dispatcher = expiredThenRenewal()
        switchRightAfterTheRenewalIsStored()
        val response = http().newCall(business()).execute()
        assertEquals(403, response.code)
        response.close()
        assertEquals(2, server.requestCount) // business + renewal; no resend
        assertEquals(sessionB, client.sessionId()) // account B kept its own grant
        assertEquals(keyB, store.record!!.grant!!.keyId)
    }

    @Test fun urlConnectionAnAccountSwitchRightAfterTheRenewalNeverResendsTheOldRequest() {
        server.dispatcher = expiredThenRenewal()
        switchRightAfterTheRenewalIsStored()
        val conn = urlPost()
        assertEquals(403, conn.responseCode)
        conn.disconnect()
        assertEquals(2, server.requestCount)
        assertEquals(sessionB, client.sessionId())
    }

    // LIFE-02, HttpURLConnection transport: the same late answers as the OkHttp ones above, after a LOGOUT (not an account switch).

    @Test fun urlConnectionLateSessionExpiredAfterLogoutDoesNotRecreateAGrant() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                if (request.path == "/api/demandas") client.reset() // the user logs out while the request is on the wire
                return MockResponse().setResponseCode(403).setBody("{\"code\":\"session-expired\"}")
            }
        }
        val conn = urlPost()
        assertEquals(403, conn.responseCode) // goes back to the caller of the old session's request
        conn.disconnect()
        assertEquals(1, server.requestCount) // no renewal, no resend
        assertNull(store.record) // the logout stays a logout: no grant recreated
        assertEquals(InstallationState.NotEnrolled, client.state())
    }

    @Test fun urlConnectionLateRenewalAnswerAfterLogoutIsDroppedAndNothingIsSent() {
        client.markGrantStale() // due: the transport renews before signing
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse =
                if (request.path == "/sessions") renewalOk() else MockResponse().setResponseCode(200)
        }
        // The logout happens on the calling thread (the renewal holds the client lock, so another thread would wait for it)
        // while the renewal is on the wire: the 200 that comes back is late.
        val loggingOut = SentomaruUrlConnection.Opener { url ->
            opener.open(url).also { if (url.path == "/sessions") client.reset() }
        }
        assertThrows(SentomaruException::class.java) {
            SentomaruUrlConnection.send(client, null, "POST", URL("https://$host:${server.port}/api/demandas"),
                "{\"id\":1}".toByteArray(), mapOf("x-sentomaru-operation" to "submit"), null, loggingOut)
        } // the business request is never signed under a grant that is gone
        assertEquals(1, server.requestCount) // only the renewal reached the server
        assertNull(store.record) // the late renewed grant was not stored
        assertEquals(InstallationState.NotEnrolled, client.state())
    }
}
