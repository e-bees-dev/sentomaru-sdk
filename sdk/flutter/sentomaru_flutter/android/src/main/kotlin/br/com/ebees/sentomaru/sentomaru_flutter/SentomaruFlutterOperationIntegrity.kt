package br.com.ebees.sentomaru.sentomaru_flutter

import br.com.ebees.sentomaru.sdk.SentomaruClient
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel.Result
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * G28 (Android): the Flutter-only method `operationIntegrityToken` of `SentomaruClient.operationIntegrityToken` in Dart,
 * over the SDK's [SentomaruClient.operationIntegrityToken]. Runs on its own worker thread and is strictly fail-open:
 * missing/invalid arguments, uninitialized client, detached executor or any exception answer `null` (never an error).
 */
class SentomaruFlutterOperationIntegrity internal constructor(
    private val port: () -> Port?,
    private val post: (Runnable) -> Unit,
    private val executor: ExecutorService = Executors.newSingleThreadExecutor(),
) {
    /** Seam for JVM tests. */
    internal interface Port {
        fun token(operationId: String, body: ByteArray): String?
    }

    fun handles(method: String): Boolean = method in METHODS

    fun onMethodCall(call: MethodCall, result: Result) {
        val args = call.arguments as? Map<*, *>
        val operationId = args?.get("operationId") as? String
        val body = args?.get("body") as? ByteArray
        if (operationId == null || operationId.isEmpty() || body == null) {
            return reply { result.success(null) }
        }
        val task = Runnable {
            val token: String? = try {
                port()?.token(operationId, body)
            } catch (_: Throwable) {
                null
            }
            reply { result.success(token) }
        }
        try {
            executor.execute(task)
        } catch (_: RejectedExecutionException) {
            reply { result.success(null) }
        }
    }

    fun shutdown() {
        executor.shutdownNow()
    }

    private fun reply(block: () -> Unit) = post(Runnable { block() })

    internal companion object {
        const val OPERATION_INTEGRITY_TOKEN = "operationIntegrityToken"
        val METHODS = setOf(OPERATION_INTEGRITY_TOKEN)

        fun forClient(
            client: () -> SentomaruClient?,
            post: (Runnable) -> Unit,
        ): SentomaruFlutterOperationIntegrity =
            SentomaruFlutterOperationIntegrity({ client()?.let(::sdkPort) }, post)

        fun sdkPort(client: SentomaruClient): Port = object : Port {
            override fun token(operationId: String, body: ByteArray): String? =
                client.operationIntegrityToken(operationId, body)
        }
    }
}
