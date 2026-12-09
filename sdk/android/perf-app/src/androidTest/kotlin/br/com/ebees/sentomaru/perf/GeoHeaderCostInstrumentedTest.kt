package br.com.ebees.sentomaru.perf

import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge
import br.com.ebees.sentomaru.sdk.EnrollmentGrant
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import br.com.ebees.sentomaru.sdk.SentomaruLocationFix
import br.com.ebees.sentomaru.sdk.SentomaruLocationSharing
import br.com.ebees.sentomaru.sdk.transport.addSentomaru
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.util.Base64
import java.util.UUID

/**
 * Cost of the `x-sentomaru-location` header (never in CI). `geo` = `on` or `off`; absent, the test returns at once.
 * Signs `count` requests through the real SDK interceptor and answers each one locally: nothing is sent. The position is
 * a SYNTHETIC point; the device's location is never read. The enrollment is local (made-up grant): no server.
 */
@RunWith(AndroidJUnit4::class)
class GeoHeaderCostInstrumentedTest {
    @Test
    fun cost() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val arguments = InstrumentationRegistry.getArguments()
        val geo = arguments.getString("geo") ?: return
        require(geo == "on" || geo == "off") { "geo must be on or off" }
        val count = arguments.getString("count")?.toInt() ?: 3000
        val sharing = if (geo == "on") SentomaruLocationSharing({ SentomaruLocationFix(-23.5505, -46.6333, 25.0) }) else null
        val config = SentomaruConfig(organization = "org-a", app = "app-a", environment = "hml", allowedHosts = setOf("lab.invalid"),
            enrollmentUrl = "https://lab.invalid/v1/org-a/app-a/hml/installations", locationSharing = sharing)
        val client = SentomaruClient.initialize(instrumentation.targetContext, config)
        client.reset()
        val random = Base64.getEncoder().encodeToString(ByteArray(32) { 7 })
        val challengeId = UUID.randomUUID().toString()
        client.enroll(EnrollmentChallenge(challengeId, random, ByteArray(32) { 9 }, Instant.now().plusSeconds(60))) {
            EnrollmentGrant(UUID.randomUUID().toString(), challengeId, UUID.randomUUID().toString(), "unknown", "notEvaluated")
        }
        var withHeader = 0
        val local = Interceptor { chain ->
            val request = chain.request()
            if (request.header("x-sentomaru-location") != null) withHeader++
            Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(200).message("OK").body("{}".toResponseBody()).build()
        }
        val http = OkHttpClient.Builder().addSentomaru(client).addInterceptor(local).build()
        val request = Request.Builder().url("https://lab.invalid/orders").header("x-sentomaru-operation", "checkout")
            .post("{}".toByteArray().toRequestBody("application/json".toMediaType())).build()
        fun send() = http.newCall(request).execute().close()
        repeat(100) { send() }
        withHeader = 0
        val wall = SystemClock.elapsedRealtimeNanos()
        val cpu = Process.getElapsedCpuTime()
        repeat(count) { send() }
        val cpuMs = Process.getElapsedCpuTime() - cpu
        val wallMs = (SystemClock.elapsedRealtimeNanos() - wall) / 1e6
        client.reset()
        assertEquals(if (geo == "on") count else 0, withHeader)
        val result = JSONObject().put("geo", geo).put("count", count).put("withHeader", withHeader)
            .put("wallMs", wallMs).put("processCpuMs", cpuMs)
        instrumentation.addResults(Bundle().apply { putString("geocost", result.toString()) })
    }
}
