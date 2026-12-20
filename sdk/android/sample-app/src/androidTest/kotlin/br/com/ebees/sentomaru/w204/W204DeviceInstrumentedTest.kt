package br.com.ebees.sentomaru.w204

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge
import br.com.ebees.sentomaru.sdk.EnrollmentGrant
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import br.com.ebees.sentomaru.sdk.transport.SentomaruOperation
import br.com.ebees.sentomaru.sdk.transport.addSentomaru
import br.com.ebees.sentomaru.sdk.transport.withOperationIntegrity
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.IOException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * w204 device proofs against a LOCAL cluster (never HML or production), driven by `verification/run_w204_device.py` through
 * the synthetic consumer over `adb reverse`. Each test runs only when the runner passes its arguments, so a plain
 * `am instrument` of the package skips them (assumption, never counted as passed by the runner):
 *  - [test_W204_enroll] (G18): `SentomaruClient.initialize` (which declares `Settings.Secure.ANDROID_ID` as `deviceId`), enrollment
 *    as the account the runner names, then one signed operation; prints the installation id and the operation's HTTP status
 *    and code. The runner suspends, reinstalls and compares `device_ref` on the server side.
 *  - [test_W204_playIntegrity] (G28): asks Google Play services for a real token (classic and standard, without a Cloud project
 *    number, since the lab app has none) and prints the exact error; shows `withOperationIntegrity` leaves the request unchanged
 *    without a token; then sends two signed operations, one with a runner-chosen synthetic value in `x-sentomaru-play-integrity`
 *    and one without, and prints the decision fields of both.
 * Output: `INSTRUMENTATION_STATUS: w204=<fixed words>` lines; never the ANDROID_ID, a key or a signature.
 */
@RunWith(AndroidJUnit4::class)
class W204DeviceInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val args = InstrumentationRegistry.getArguments()
    private val trustAll = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
    private val plain: OkHttpClient = SSLContext.getInstance("TLS").apply {
        init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
    }.let { ssl ->
        OkHttpClient.Builder().sslSocketFactory(ssl.socketFactory, trustAll).hostnameVerifier { _, _ -> true }
            .followRedirects(false).followSslRedirects(false).readTimeout(20, TimeUnit.SECONDS).build()
    }

    private class Target(val org: String, val app: String, val env: String, val port: Int, val subject: String) {
        val host = "localhost"
        val base get() = "https://$host:$port"
    }

    private fun target(): Target {
        val port = args.getString("w204_port")
        val subject = args.getString("w204_subject")
        assumeTrue("run by verification/run_w204_device.py", port != null && subject != null)
        val scope = (args.getString("w204_scope") ?: "org-a/app-a/hml").split('/')
        return Target(scope[0], scope[1], scope[2], port!!.toInt(), subject!!)
    }

    private fun client(t: Target) = SentomaruClient.initialize(context, SentomaruConfig(t.org, t.app, t.env, setOf(t.host),
        "${t.base}/v1/${t.org}/${t.app}/${t.env}/installations"))

    private fun enroll(sdk: SentomaruClient, t: Target): String {
        val response = plain.newCall(Request.Builder().url("${t.base}/api/consumer/challenge")
            .post(JSONObject().put("subject", t.subject).put("tenant", "tenant-w204").toString()
                .toRequestBody("application/json".toMediaType())).build()).execute()
        val c = JSONObject(response.body?.string().orEmpty())
        assertTrue("challenge: HTTP ${response.code}", response.isSuccessful)
        val challenge = EnrollmentChallenge(c.getString("id"), c.getString("token"),
            Base64.getDecoder().decode(c.getString("attestationChallenge")), Instant.parse(c.getString("expiresAt")))
        var installation = ""
        sdk.enroll(challenge) { signed ->
            val request = Request.Builder().url(signed.targetUri).post(signed.body().toRequestBody("application/json".toMediaType()))
            signed.headers.forEach { (k, v) -> request.header(k, v) }
            val r = plain.newCall(request.build()).execute()
            val body = r.body?.string().orEmpty()
            if (!r.isSuccessful) {
                report("ENROLL_FAILED http=${r.code} code=${code(body)}")
                throw IOException("enrollment: HTTP ${r.code}")
            }
            val g = JSONObject(body)
            installation = g.getString("installationId")
            EnrollmentGrant(installation, g.getString("keyId"), g.getString("sessionId"),
                g.getString("hardwareStatus"), g.getString("attestationStatus"))
        }
        return installation
    }

    private fun operationRequest(t: Target, operationId: String?, body: String): Request = Request.Builder()
        .url("${t.base}/v1/${t.org}/${t.app}/${t.env}/operations/submit")
        .tag(SentomaruOperation::class.java, SentomaruOperation("submit"))
        .apply { if (operationId != null) header("x-sentomaru-operation-id", operationId) }
        // The synthetic consumer's evaluation context (stripped before the API): the account of this installation.
        .header("X-Consumer-Subject", t.subject).header("X-Consumer-Tenant", "tenant-w204")
        .post(body.toRequestBody("application/json".toMediaType())).build()

    private fun code(body: String): String = try { JSONObject(body).optString("code", "-").ifEmpty { "-" } } catch (_: Exception) { "-" }

    @Test
    fun test_W204_enroll() {
        val t = target()
        val sdk = client(t)
        sdk.reset()
        val installation = enroll(sdk, t)
        val http = plain.newBuilder().addSentomaru(sdk).build()
        val response = http.newCall(operationRequest(t, null, "{\"value\":1}")).execute()
        val body = response.body?.string().orEmpty()
        report("ENROLL installationId=$installation scope=${t.org}/${t.app}/${t.env} op.http=${response.code} op.code=${code(body)}")
    }

    @Test
    fun test_W204_playIntegrity() {
        val t = target()
        val synthetic = args.getString("w204_pi_token")
        assumeTrue("synthetic header value from the runner", synthetic != null)
        // 1. A real token: classic and standard requests, no Cloud project number (none exists for the lab app).
        report("PI_CLASSIC ${googleAttempt(standard = false)}")
        report("PI_STANDARD ${googleAttempt(standard = true)}")

        val sdk = client(t)
        sdk.reset()
        val installation = enroll(sdk, t)
        val http = plain.newBuilder().addSentomaru(sdk).build()
        // 2. The SDK helper without a configured source returns the request unchanged (no header).
        val probe = operationRequest(t, "w204-pi-probe-" + UUID.randomUUID().toString().take(8), "{\"value\":2}")
        val helped = sdk.withOperationIntegrity(probe)
        report("PI_HELPER unchanged=${helped === probe} header=${helped.header("x-sentomaru-play-integrity") != null}")
        // 3. Same operation shape with and without the header; the decision must be the same.
        for ((label, withHeader) in listOf("WITH" to true, "WITHOUT" to false)) {
            val opId = "w204-pi-" + label.lowercase() + "-" + UUID.randomUUID().toString().take(8)
            var request = operationRequest(t, opId, "{\"value\":3}")
            if (withHeader) request = request.newBuilder().header("x-sentomaru-play-integrity", synthetic!!).build()
            val response = http.newCall(request).execute()
            val body = response.body?.string().orEmpty()
            val json = try { JSONObject(body) } catch (_: Exception) { JSONObject() }
            val pi = json.optJSONObject("playIntegrity")
            report("PI_OP_$label installationId=$installation http=${response.code} code=${code(body)} " +
                "proofStatus=${json.optString("proofStatus", "-")} policyStatus=${json.optString("policyStatus", "-")} " +
                "recommendedAction=${json.optString("recommendedAction", "-")} reasons=${json.optJSONArray("reasonCodes")?.join(",") ?: "-"} " +
                "pi.status=${pi?.optString("status") ?: "absent"} pi.reason=${pi?.optString("reason") ?: "absent"}")
        }
    }

    /** Calls Google Play services by reflection (the integrity library is the SDK's implementation dependency, not the test's). */
    private fun googleAttempt(standard: Boolean): String {
        val loader = context.classLoader
        return try {
            val factory = loader.loadClass("com.google.android.play.core.integrity.IntegrityManagerFactory")
            val task: Any = if (standard) {
                val manager = factory.getMethod("createStandard", android.content.Context::class.java).invoke(null, context)!!
                val requestClass = loader.loadClass("com.google.android.play.core.integrity.StandardIntegrityManager\$PrepareIntegrityTokenRequest")
                val builder = requestClass.getMethod("builder").invoke(null)!!
                val built = builder.javaClass.methods.first { it.name == "build" && it.parameterCount == 0 }.apply { isAccessible = true }.invoke(builder)
                manager.javaClass.methods.first { it.name == "prepareIntegrityToken" }.apply { isAccessible = true }.invoke(manager, built)!!
            } else {
                val manager = factory.getMethod("create", android.content.Context::class.java).invoke(null, context)!!
                val requestClass = loader.loadClass("com.google.android.play.core.integrity.IntegrityTokenRequest")
                val builder = requestClass.getMethod("builder").invoke(null)!!
                builder.javaClass.methods.first { it.name == "setNonce" }.apply { isAccessible = true }
                    .invoke(builder, "w204-lab-nonce-" + UUID.randomUUID().toString().replace("-", ""))
                val built = builder.javaClass.methods.first { it.name == "build" && it.parameterCount == 0 }.apply { isAccessible = true }.invoke(builder)
                manager.javaClass.methods.first { it.name == "requestIntegrityToken" }.apply { isAccessible = true }.invoke(manager, built)!!
            }
            val tasks = loader.loadClass("com.google.android.gms.tasks.Tasks")
            val taskClass = loader.loadClass("com.google.android.gms.tasks.Task")
            val result = tasks.getMethod("await", taskClass, Long::class.javaPrimitiveType, TimeUnit::class.java)
                .invoke(null, task, 15L, TimeUnit.SECONDS)
            "outcome=token-or-provider class=${result?.javaClass?.simpleName}"
        } catch (e: Throwable) {
            var cause: Throwable = e
            while ((cause is java.lang.reflect.InvocationTargetException || cause is java.util.concurrent.ExecutionException) && cause.cause != null)
                cause = cause.cause!!
            val errorCode = try { cause.javaClass.getMethod("getErrorCode").invoke(cause) } catch (_: Exception) { "n/a" }
            val message = (cause.message ?: "").replace(Regex("\\s+"), " ").take(240)
            "outcome=error exception=${cause.javaClass.name} errorCode=$errorCode message=\"$message\""
        }
    }

    private fun report(line: String) {
        android.util.Log.i("W204", line)
        instrumentation.sendStatus(3, android.os.Bundle().apply { putString("w204", line) })
    }
}
