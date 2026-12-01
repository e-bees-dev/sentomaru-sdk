@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package br.com.ebees.sentomaru.lab

import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.Foundation.NSData
import platform.Foundation.NSHTTPURLResponse
import platform.Foundation.NSLog
import platform.Foundation.NSMutableURLRequest
import platform.Foundation.NSURL
import platform.Foundation.NSURLSession
import platform.Foundation.HTTPBody
import platform.Foundation.HTTPMethod
import platform.Foundation.create
import platform.Foundation.dataTaskWithRequest
import platform.Foundation.setValue
import platform.posix.memcpy
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

actual fun platformLog(line: String) {
    // Um String do Kotlin não é um NSString num argumento variádico: `NSLog("%@", line)` derrubou o app no iPhone (SIGTRAP em objc_opt_respondsToSelector).
    // O texto vai como formato, com `%` escapado, e NSLog converte o parâmetro de formato.
    NSLog(line.replace("%", "%%"))
}

private fun ByteArray.toNSData(): NSData =
    if (isEmpty()) NSData() else usePinned { NSData.create(bytes = it.addressOf(0), length = size.toULong()) }

private fun NSData.toByteArray(): ByteArray {
    val n = length.toInt()
    if (n == 0) return ByteArray(0)
    return ByteArray(n).also { out -> out.usePinned { memcpy(it.addressOf(0), bytes, length) } }
}

actual fun platformLabHttp(): LabHttp = object : LabHttp {
    override suspend fun post(url: String, headers: Map<String, String>, body: ByteArray): LabReply = suspendCancellableCoroutine { cont ->
        val target = NSURL.URLWithString(url)
        if (target == null) { cont.resumeWithException(LabFailure("url-invalida")); return@suspendCancellableCoroutine }
        val req = NSMutableURLRequest(target)
        req.HTTPMethod = "POST"
        req.setTimeoutInterval(20.0)
        headers.forEach { (k, v) -> req.setValue(v, forHTTPHeaderField = k) }
        req.HTTPBody = body.toNSData()
        val task = NSURLSession.sharedSession.dataTaskWithRequest(req) { data, response, error ->
            val status = (response as? NSHTTPURLResponse)?.statusCode?.toInt()
            if (error != null || status == null) cont.resumeWithException(LabFailure("NSURLSession"))
            else cont.resume(LabReply(status, data?.toByteArray()?.decodeToString() ?: ""))
        }
        cont.invokeOnCancellation { task.cancel() }
        task.resume()
    }
}
