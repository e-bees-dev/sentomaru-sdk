package br.com.ebees.sentomaru.sdk.transport

import br.com.ebees.sentomaru.sdk.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/** Geo: the opt-in `x-sentomaru-location` header (format, 128-byte limit, off by default, permission gate, nothing stored). */
class LocationHeaderTest {
    private val now = Instant.parse("2026-10-09T10:00:00Z")
    private val session = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    private val keyId = "11111111-2222-4333-8444-555555555555"
    private var server: MockWebServer? = null

    @After fun tearDown() { server?.shutdown() }

    // ---- format and limit ----

    @Test fun `format is the contract json`() {
        assertEquals("""{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}""",
            SentomaruLocationHeader.encode(SentomaruLocationFix(-23.55, -46.63, 25.0)))
    }

    @Test fun `accuracy is rounded up to whole meters and is optional`() {
        assertEquals("""{"latitude":1,"longitude":2.5,"accuracyMeters":13}""", SentomaruLocationHeader.encode(SentomaruLocationFix(1.0, 2.5, 12.2)))
        assertEquals("""{"latitude":1,"longitude":2}""", SentomaruLocationHeader.encode(SentomaruLocationFix(1.0, 2.0, null)))
    }

    @Test fun `plain notation five decimals and no scientific form`() {
        assertEquals("""{"latitude":0.00001,"longitude":-0.00001,"accuracyMeters":0}""",
            SentomaruLocationHeader.encode(SentomaruLocationFix(0.000012, -0.000012, 0.0)))
        assertEquals("""{"latitude":0,"longitude":0}""", SentomaruLocationHeader.encode(SentomaruLocationFix(-0.0000001, 0.0)))
    }

    @Test fun `worst case value stays within 128 bytes`() {
        val value = SentomaruLocationHeader.encode(SentomaruLocationFix(-89.12345, -179.12345, 99_999.5))!!
        assertTrue(value.toByteArray().size <= SentomaruLocationHeader.MAX_BYTES)
        assertEquals(128, SentomaruLocationHeader.MAX_BYTES)
    }

    @Test fun `out of range or not finite is left out`() {
        listOf(SentomaruLocationFix(90.1, 0.0), SentomaruLocationFix(-90.1, 0.0), SentomaruLocationFix(0.0, 180.1),
            SentomaruLocationFix(0.0, -180.1), SentomaruLocationFix(Double.NaN, 0.0), SentomaruLocationFix(0.0, Double.POSITIVE_INFINITY),
            SentomaruLocationFix(0.0, 0.0, -1.0), SentomaruLocationFix(0.0, 0.0, 100_001.0), SentomaruLocationFix(0.0, 0.0, Double.NaN))
            .forEach { assertNull(SentomaruLocationHeader.encode(it)) }
    }

    // ---- gating ----

    @Test fun `permission gate asks on every call and answers nothing without permission`() {
        var granted = false
        var reads = 0
        val gated = SentomaruLocationSharing.permissionGated({ granted }, SentomaruLocationSource { reads++; SentomaruLocationFix(1.0, 2.0) })
        assertNull(gated.lastKnown()); assertEquals(0, reads)
        granted = true
        assertNotNull(gated.lastKnown())
        granted = false // revoked later: stops at once
        assertNull(gated.lastKnown()); assertEquals(1, reads)
    }

    @Test fun `a failing source costs only the header`() {
        val sharing = SentomaruLocationSharing(SentomaruLocationSource { throw IllegalStateException("boom") })
        assertNull(sharing.headerFor("evaluate"))
    }

    @Test fun `operations limit the header`() {
        val sharing = SentomaruLocationSharing(SentomaruLocationSource { SentomaruLocationFix(1.0, 2.0) }, setOf("evaluate"))
        assertNotNull(sharing.headerFor("evaluate"))
        assertNull(sharing.headerFor("submit"))
    }

    @Test fun `off by default`() {
        assertNull(config(null).locationSharing)
    }

    // ---- on the wire (OkHttp) ----

    @Test fun `no header when sharing is off`() {
        val (http, srv) = signedHttpClient(null)
        srv.enqueue(MockResponse().setResponseCode(200))
        http.newCall(post(srv)).execute().close()
        assertNull(srv.takeRequest().getHeader("x-sentomaru-location"))
    }

    @Test fun `sharing off covers a header the caller set on its own`() {
        val (http, srv) = signedHttpClient(null)
        srv.enqueue(MockResponse().setResponseCode(200))
        http.newCall(post(srv, "x-sentomaru-location" to "caller")).execute().close()
        val recorded = srv.takeRequest()
        assertEquals("caller", recorded.getHeader("x-sentomaru-location"))
        assertTrue(covered(recorded))
    }

    @Test fun `header present with opt in, covered by the signature, and the caller copy is replaced`() {
        val (http, srv) = signedHttpClient(SentomaruLocationSharing(SentomaruLocationSource { SentomaruLocationFix(-23.55, -46.63, 25.0) }))
        srv.enqueue(MockResponse().setResponseCode(200))
        http.newCall(post(srv, "x-sentomaru-location" to "spoof")).execute().close()
        val recorded = srv.takeRequest()
        assertEquals("""{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}""", recorded.getHeader("x-sentomaru-location"))
        assertEquals(1, recorded.headers.values("x-sentomaru-location").size)
        assertTrue(covered(recorded))
    }

    @Test fun `opt in without a position sends no header and drops the caller copy`() {
        val (http, srv) = signedHttpClient(SentomaruLocationSharing(SentomaruLocationSource { null }))
        srv.enqueue(MockResponse().setResponseCode(200))
        http.newCall(post(srv, "x-sentomaru-location" to "spoof")).execute().close()
        assertNull(srv.takeRequest().getHeader("x-sentomaru-location"))
    }

    @Test fun `no header and not covered when sharing is off`() {
        val (http, srv) = signedHttpClient(null)
        srv.enqueue(MockResponse().setResponseCode(200))
        http.newCall(post(srv)).execute().close()
        assertFalse(covered(srv.takeRequest()))
    }

    @Test fun `permission denied or revoked leaves no header, covered or not, and no old value`() {
        var granted = false
        val (http, srv) = signedHttpClient(SentomaruLocationSharing(
            SentomaruLocationSharing.permissionGated({ granted }, SentomaruLocationSource { SentomaruLocationFix(1.0, 2.0) })))
        for (state in listOf(false, true, false)) {
            granted = state
            srv.enqueue(MockResponse().setResponseCode(200))
            http.newCall(post(srv)).execute().close()
            val recorded = srv.takeRequest()
            assertEquals(state, recorded.getHeader("x-sentomaru-location") != null)
            assertEquals(state, covered(recorded))
        }
    }

    @Test fun `urlconnection path applies the same rule`() {
        val client = SentomaruClient(config(SentomaruLocationSharing(SentomaruLocationSource { SentomaruLocationFix(1.0, 2.0) })),
            TestJcaKeys(), TestStore(), Clock.fixed(now, ZoneOffset.UTC))
        val applied = SentomaruWire.withLocation(client, "evaluate", mapOf("X-Sentomaru-Location" to "spoof", "a" to "b"))
        assertEquals("""{"latitude":1,"longitude":2}""", applied["x-sentomaru-location"])
        assertEquals("b", applied["a"])
        assertEquals(1, applied.keys.count { it.equals("x-sentomaru-location", ignoreCase = true) })
        val off = SentomaruClient(config(null), TestJcaKeys(), TestStore(), Clock.fixed(now, ZoneOffset.UTC))
        val same = mapOf("x-sentomaru-location" to "caller")
        assertSame(same, SentomaruWire.withLocation(off, "evaluate", same))
    }

    @Test fun `the coordinate is never written to the log or the store`() {
        val store = TestStore()
        val (http, srv) = signedHttpClient(SentomaruLocationSharing(SentomaruLocationSource { SentomaruLocationFix(-23.55123, -46.63456, 25.0) }), store)
        srv.enqueue(MockResponse().setResponseCode(200))
        http.newCall(post(srv)).execute().close()
        assertFalse(store.record.toString().contains("23.55123"))
        assertFalse(SentomaruWire.SENTOMARU_HEADERS.isEmpty())
        assertTrue(SentomaruWire.SENTOMARU_HEADERS.contains("x-sentomaru-location")) // stripped on unsigned/off-allowlist hops
    }

    // ---- support ----

    private fun covered(recorded: okhttp3.mockwebserver.RecordedRequest) =
        recorded.getHeader("signature-input")!!.contains("\"x-sentomaru-location\"")

    private fun config(sharing: SentomaruLocationSharing?, host: String = "localhost", port: Int = 1) = SentomaruConfig(
        organization = "org", app = "app", environment = "hml", allowedHosts = setOf(host, "localhost", "127.0.0.1"),
        enrollmentUrl = "https://$host:$port/enroll", locationSharing = sharing)

    private fun signedHttpClient(sharing: SentomaruLocationSharing?, store: TestStore = TestStore()): Pair<OkHttpClient, MockWebServer> {
        val srv = MockWebServer().also { it.useHttps(TestTls.sslContext.socketFactory, false); it.start() }
        server = srv
        val cfg = config(sharing, srv.hostName, srv.port)
        val client = SentomaruClient(cfg, TestJcaKeys(), store, Clock.fixed(now, ZoneOffset.UTC))
        client.enroll(EnrollmentChallenge(keyId, Base64.getEncoder().encodeToString(ByteArray(32) { 1 }), ByteArray(32) { 2 }, now.plusSeconds(300))) {
            EnrollmentGrant(session, keyId, session, "hardware", "verified")
        }
        val http = OkHttpClient.Builder().sslSocketFactory(TestTls.sslContext.socketFactory, TestTls.trustManager)
            .hostnameVerifier { _, _ -> true }.addSentomaru(client).build()
        return http to srv
    }

    private fun post(srv: MockWebServer, vararg extra: Pair<String, String>): Request {
        val b = Request.Builder().url("https://${srv.hostName}:${srv.port}/api/v1/evaluations")
            .header("x-sentomaru-operation", "evaluate").header("content-type", "application/json")
        extra.forEach { (k, v) -> b.header(k, v) }
        return b.post("{}".toRequestBody("application/json".toMediaType())).build()
    }
}
