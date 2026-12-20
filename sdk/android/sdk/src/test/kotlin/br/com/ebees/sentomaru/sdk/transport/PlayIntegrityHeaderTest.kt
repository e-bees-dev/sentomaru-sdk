package br.com.ebees.sentomaru.sdk.transport

import br.com.ebees.sentomaru.sdk.IntegrityRequestHash
import br.com.ebees.sentomaru.sdk.OperationIntegrity
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import org.junit.Assert.*
import org.junit.Test

/**
 * G28 (w204): the helper that puts the per-operation Play Integrity token on the request the app sends through the SDK
 * client. Google is simulated: the token carries the binding it was asked for.
 */
class PlayIntegrityHeaderTest {
    private val pkg = "com.example.app"
    private val op = "pix-0001-20261214"
    private val body = """{"amount":"150.00"}"""

    private fun request(operationId: String? = op, payload: RequestBody? = body.toRequestBody("application/json".toMediaType())) =
        Request.Builder().url("https://api.example.com/v1/pix").apply {
            operationId?.let { header("x-sentomaru-operation-id", it) }
            post(payload ?: ByteArray(0).toRequestBody(null))
        }.build()

    private fun simulated(asked: MutableList<String>) = { id: String, bytes: ByteArray ->
        OperationIntegrity({ hash -> asked += hash; "sim.$hash" }, pkg).token(id, bytes)
    }

    @Test fun theTokenOfThisOperationAndBodyGoesInTheHeader() {
        val asked = mutableListOf<String>()
        val out = PlayIntegrityHeader.attach(request(), simulated(asked))
        val expected = IntegrityRequestHash.forOperation(pkg, op, body.toByteArray())
        assertEquals(listOf(expected), asked)
        assertEquals("sim.$expected", out.header(PlayIntegrityHeader.NAME))
        assertEquals(op, out.header("x-sentomaru-operation-id"))
        assertTrue("the Sentomaru headers are stripped on a hop the SDK does not govern",
            PlayIntegrityHeader.NAME in SentomaruWire.SENTOMARU_HEADERS)
    }

    @Test fun withoutAnOperationIdOrATokenTheRequestIsUnchanged() {
        val asked = mutableListOf<String>()
        val noId = request(operationId = null)
        assertSame(noId, PlayIntegrityHeader.attach(noId, simulated(asked)))
        assertTrue(asked.isEmpty())
        val notConfigured = request()
        assertSame(notConfigured, PlayIntegrityHeader.attach(notConfigured) { _, _ -> null })
        val badId = request(operationId = "short")
        assertSame(badId, PlayIntegrityHeader.attach(badId, simulated(asked)))
    }

    @Test fun aTokenOutsideTheHeaderShapeOrAOneShotBodyIsNotSent() {
        val tooLong = request()
        assertSame(tooLong, PlayIntegrityHeader.attach(tooLong) { _, _ -> "a".repeat(PlayIntegrityHeader.MAX_BYTES + 1) })
        assertNotSame(request(), PlayIntegrityHeader.attach(request()) { _, _ -> "a".repeat(PlayIntegrityHeader.MAX_BYTES) })
        val oneShot = request(payload = object : RequestBody() {
            override fun contentType() = "application/json".toMediaType()
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) { sink.writeUtf8(body) }
        })
        var called = false
        assertSame(oneShot, PlayIntegrityHeader.attach(oneShot) { _, _ -> called = true; "t" })
        assertFalse(called)
    }
}
