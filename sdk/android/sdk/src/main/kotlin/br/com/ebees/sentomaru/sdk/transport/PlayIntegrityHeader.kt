package br.com.ebees.sentomaru.sdk.transport

import br.com.ebees.sentomaru.core.Profile
import br.com.ebees.sentomaru.sdk.SentomaruClient
import okhttp3.Request
import okio.Buffer

/**
 * G28: the per-operation Play Integrity token travels in [NAME], next to `x-sentomaru-operation-id`, in the same request
 * (Sentomaru Play Integrity API contract, "Por operação"). The server answers 400 `play-integrity-token-format` above
 * [MAX_BYTES]; without its Google credential it records `not-verified`. Advisory: never changes the decision.
 */
object PlayIntegrityHeader {
    const val NAME = "x-sentomaru-play-integrity"
    const val MAX_BYTES = 8 * 1024

    /**
     * Returns [request] with [NAME] set to the token [token] produced for its operation id and its exact body bytes, or
     * [request] unchanged when there is no single operation id, the body cannot be read twice (one-shot or duplex), the
     * source answers nothing or the token is outside the header shape. Never throws for a missing token.
     */
    internal fun attach(request: Request, token: (operationId: String, body: ByteArray) -> String?): Request {
        val operationId = request.headers(Profile.OPERATION_ID_HEADER).singleOrNull() ?: return request
        val body = request.body
        if (body != null && (body.isOneShot() || body.isDuplex())) return request
        val bytes = body?.let { Buffer().also(it::writeTo).readByteArray() } ?: ByteArray(0)
        val value = try {
            token(operationId, bytes)
        } catch (_: IllegalArgumentException) {
            null // an operation id outside the header shape: the interceptor refuses the request itself
        } ?: return request
        if (value.isEmpty() || value.length > MAX_BYTES || value.any { it <= ' ' || it >= '\u007f' }) return request
        return request.newBuilder().header(NAME, value).build()
    }
}

/**
 * G28: puts the Play Integrity token of this operation on an OkHttp [request] the app sends through the SDK client
 * ([SentomaruInterceptor]). The request must already carry `x-sentomaru-operation-id` and its final body: the token is
 * bound to both. Blocking (Google may take seconds): call it off the main thread, before `newCall(...)`. Without Play
 * Integrity configured, or on any failure, the request comes back unchanged.
 */
fun SentomaruClient.withOperationIntegrity(request: Request): Request =
    PlayIntegrityHeader.attach(request) { operationId, body -> operationIntegrityToken(operationId, body) }
