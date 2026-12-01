package br.com.ebees.sentomaru.lab

import android.util.Log
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

actual fun platformLog(line: String) {
    Log.i(LabLog.TAG, line.removePrefix(LabLog.TAG + " "))
}

actual fun platformLabHttp(): LabHttp = object : LabHttp {
    override suspend fun post(url: String, headers: Map<String, String>, body: ByteArray): LabReply = withContext(Dispatchers.IO) {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"; c.connectTimeout = 15_000; c.readTimeout = 20_000; c.doOutput = true
            headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
            c.outputStream.use { it.write(body) }
            val status = c.responseCode
            val stream = if (status in 200..399) c.inputStream else c.errorStream
            LabReply(status, stream?.use { it.readBytes().decodeToString() } ?: "")
        } finally {
            c.disconnect()
        }
    }
}
