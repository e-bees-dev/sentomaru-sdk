package br.com.ebees.sentomaru.sentomaru_flutter

import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel.Result
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * G28 (Android): the channel side of `SentomaruClient.operationIntegrityToken` in Dart. Strictly fail-open:
 * missing/invalid arguments, uninitialized client, port exceptions or detached executor always answer `null`.
 */
class SentomaruFlutterOperationIntegrityTest {
    private class Recorder : Result {
        val done = CountDownLatch(1)
        @Volatile var value: Any? = null
        @Volatile var error: String? = null
        @Volatile var succeeded = false
        override fun success(result: Any?) { value = result; succeeded = true; done.countDown() }
        override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) { error = errorCode; done.countDown() }
        override fun notImplemented() { error = "notImplemented"; done.countDown() }
        fun await() = assertTrue("no reply", done.await(5, TimeUnit.SECONDS))
    }

    private class FakePort(
        private val reply: String? = "pi-token.jwt.sig",
        private val fail: Throwable? = null,
    ) : SentomaruFlutterOperationIntegrity.Port {
        @Volatile var thread: Thread? = null
        @Volatile var operationId: String? = null
        @Volatile var body: ByteArray? = null

        override fun token(operationId: String, body: ByteArray): String? {
            thread = Thread.currentThread()
            this.operationId = operationId
            this.body = body
            fail?.let { throw it }
            return reply
        }
    }

    private fun run(port: SentomaruFlutterOperationIntegrity.Port?, args: Any?): Recorder {
        val handler = SentomaruFlutterOperationIntegrity({ port }, { it.run() })
        val recorder = Recorder()
        handler.onMethodCall(MethodCall("operationIntegrityToken", args), recorder)
        recorder.await()
        handler.shutdown()
        return recorder
    }

    @Test fun handlesOnlyOperationIntegrityToken() {
        val handler = SentomaruFlutterOperationIntegrity({ null }, { it.run() })
        assertTrue(handler.handles("operationIntegrityToken"))
        for (method in listOf("sign", "txSign", "txConfirmAndSign", "offlineSeal", "sealedLoad")) {
            assertFalse(method, handler.handles(method))
        }
        handler.shutdown()
    }

    @Test fun runsOffCallerThreadAndReturnsToken() {
        val port = FakePort("eyJhbGciOiJFUzI1NiJ9.payload.sig")
        val body = "{\"amount\":\"10.00\"}".toByteArray()
        val recorder = run(port, mapOf("operationId" to "op-1234567890abcdef", "body" to body))
        assertTrue(recorder.succeeded)
        assertNull(recorder.error)
        assertEquals("eyJhbGciOiJFUzI1NiJ9.payload.sig", recorder.value)
        assertEquals("op-1234567890abcdef", port.operationId)
        assertArrayEquals(body, port.body)
        assertNotEquals(Thread.currentThread(), port.thread)
    }

    @Test fun missingOrInvalidArgumentsReturnNullWithoutReachingPort() {
        val port = FakePort()
        val cases = listOf<Any?>(
            null,
            "not-a-map",
            emptyMap<String, Any?>(),
            mapOf("operationId" to "", "body" to ByteArray(0)),
            mapOf("operationId" to 123, "body" to ByteArray(0)),
            mapOf("operationId" to "op-1234567890abcdef"),
            mapOf("operationId" to "op-1234567890abcdef", "body" to "not-bytes"),
            mapOf("body" to ByteArray(2)),
        )
        for (args in cases) {
            val recorder = run(port, args)
            assertTrue("expected success(null) for $args", recorder.succeeded)
            assertNull(recorder.value)
            assertNull(recorder.error)
        }
        assertNull(port.thread)
    }

    @Test fun uninitializedClientReturnsNull() {
        val recorder = run(null, mapOf("operationId" to "op-1234567890abcdef", "body" to ByteArray(0)))
        assertTrue(recorder.succeeded)
        assertNull(recorder.value)
        assertNull(recorder.error)
    }

    @Test fun portExceptionsAreFailOpenAndReturnNull() {
        val port = FakePort(fail = IllegalStateException("play integrity unavailable"))
        val recorder = run(port, mapOf("operationId" to "op-1234567890abcdef", "body" to ByteArray(4)))
        assertTrue(recorder.succeeded)
        assertNull(recorder.value)
        assertNull(recorder.error)
    }

    @Test fun detachedExecutorReturnsNull() {
        val port = FakePort()
        val handler = SentomaruFlutterOperationIntegrity({ port }, { it.run() })
        handler.shutdown()
        val recorder = Recorder()
        handler.onMethodCall(MethodCall("operationIntegrityToken", mapOf("operationId" to "op-1234567890abcdef", "body" to ByteArray(0))), recorder)
        recorder.await()
        assertTrue(recorder.succeeded)
        assertNull(recorder.value)
        assertNull(recorder.error)
        assertNull(port.thread)
    }
}
