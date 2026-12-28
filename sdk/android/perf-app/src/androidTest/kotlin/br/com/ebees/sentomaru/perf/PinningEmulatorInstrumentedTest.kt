package br.com.ebees.sentomaru.perf

import android.app.Activity
import android.content.Intent
import android.net.http.HttpEngine
import android.net.http.HttpException
import android.net.http.UrlRequest
import android.net.http.UrlResponseInfo
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.hybrid.SentomaruNetworkPins
import br.com.ebees.sentomaru.hybrid.SentomaruWebViewPinning
import br.com.ebees.sentomaru.hybrid.SentomaruWebViewPins
import br.com.ebees.sentomaru.sdk.transport.SentomaruCronetPins
import java.net.InetAddress
import java.net.UnknownHostException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.time.LocalDate
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * w228 (w226-6, part 2): the right pin and a wrong pin of the `network-pinning` section, on three stacks, in a real TLS handshake on the
 * AVD of the RASP emulator track. Run only by `verification/run_pinning_emulator.py`, which has already: made a throwaway CA and a leaf for
 * the lab host (`run_d07e_device.py mitm-certs`), served it from the runner (the d07e MITM, loopback only), put the CA in the AVD's
 * system store on a tmpfs and sent the lab host's address to that MITM with iptables (`emulator_prep_script` of d07e). The CA lives only
 * in that AVD and goes with it (wiped data, tmpfs). The right pin is the SPKI SHA-256 of that leaf (`-e w228_pin`); the wrong pins are
 * fixed values no key has. The runner also counts, at the MITM, which request paths arrived: a refused case must send nothing.
 *
 * Stacks:
 *  - `HttpEngine` (android.net.http, the platform's Cronet, API 34), pins from [SentomaruCronetPins] given to `addPublicKeyPins`, with
 *    the bypass for local trust anchors off. No Cronet library: the platform's is used (no new dependency);
 *  - OkHttp with [SentomaruNetworkPins.applyTo], the code the Capacitor, Cordova and KMP plugins and the React Native factory use;
 *  - a real `WebView` whose `WebViewClient` calls [SentomaruWebViewPinning] in `shouldInterceptRequest` (the bridges' WebView glue).
 * Not here: `CapacitorHttp` (the page's native HTTP, `HttpURLConnection`, pinned by the protected bundle's network_security_config),
 * which needs the Capacitor lab app built as a protected AAB.
 */
@RunWith(AndroidJUnit4::class)
class PinningEmulatorInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val arguments = InstrumentationRegistry.getArguments()
    private val host = arguments.getString("w228_host") ?: LAB_HOST
    private val run = arguments.getString("w228_run") ?: "nonerun0"
    private val rightPin = arguments.getString("w228_pin")
    private lateinit var activity: Activity

    @Before
    fun start() {
        assertNotNull("-e w228_pin: the SPKI pin of the MITM leaf (run_pinning_emulator.py gives it)", rightPin)
        awaitDns()
        activity = instrumentation.startActivitySync(Intent(instrumentation.targetContext, BaselineActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    @After
    fun stop() {
        activity.finish()
    }

    // ---- HttpEngine (platform Cronet)

    @Test
    fun httpEngineRightPinConnects() {
        val (status, error) = httpEngineGet(cronetPins(rightPin!!, WRONG_B), url("httpengine-ok"))
        report("httpengine-ok", if (status == 200) "PASS" else "FAIL", "status=$status error=$error")
        assertNull("HttpEngine failed with the right pin: $error", error)
        assertEquals(200, status)
    }

    @Test
    fun httpEngineWrongPinIsRefused() {
        val (status, error) = httpEngineGet(cronetPins(WRONG_A, WRONG_B), url("httpengine-bad"))
        // E3 (review w228): only Cronet's own pin error counts as the refusal; any other failure (network, TLS) is not this proof. The
        // runner adds the negative network control: the MITM must have seen a completed handshake in this case's window.
        val pinError = error?.contains(PIN_ERROR) == true
        report("httpengine-bad", if (status == null && pinError) "REFUSED" else "FAIL", "status=$status error=$error")
        assertNull("HttpEngine answered with a wrong pin", status)
        assertTrue("HttpEngine failed, but not with $PIN_ERROR: $error", pinError)
    }

    // ---- OkHttp with the bridges' SentomaruNetworkPins

    @Test
    fun okHttpRightPinConnects() {
        val (status, error) = okHttpGet(networkPins(rightPin!!, WRONG_B), url("okhttp-ok"))
        report("okhttp-ok", if (status == 200) "PASS" else "FAIL", "status=$status error=$error")
        assertNull("OkHttp failed with the right pin: $error", error)
        assertEquals(200, status)
    }

    @Test
    fun okHttpWrongPinIsRefused() {
        val (status, error) = okHttpGet(networkPins(WRONG_A, WRONG_B), url("okhttp-bad"))
        report("okhttp-bad", if (status == null && error != null) "REFUSED" else "FAIL", "status=$status error=$error")
        assertNull("OkHttp answered with a wrong pin", status)
        assertEquals("SSLPeerUnverifiedException", error)
    }

    // ---- WebView with the bridges' SentomaruWebViewPinning

    @Test
    fun webViewRightPinLoads() {
        val (text, refused) = webViewLoad(networkPins(rightPin!!, WRONG_B), url("webview-ok"))
        report("webview-ok", if (text.contains("local ok") && refused == null) "PASS" else "FAIL", "loaded=${text.contains("local ok")} read=${text != "null"} refused=$refused")
        assertNull("refused with the right pin: $refused", refused)
        assertTrue("the page's text was not read (the script did not run)", text != "null")
        assertTrue("the page did not show the MITM answer", text.contains("local ok"))
    }

    @Test
    fun webViewWrongPinIsRefused() {
        val (text, refused) = webViewLoad(networkPins(WRONG_A, WRONG_B), url("webview-bad"))
        report("webview-bad", if (refused == "pin_mismatch" && !text.contains("local ok")) "REFUSED" else "FAIL", "loaded=${text.contains("local ok")} read=${text != "null"} refused=$refused")
        assertEquals("pin_mismatch", refused)
        assertTrue("the page showed the answer with a wrong pin", !text.contains("local ok"))
    }

    // ---- helpers

    /**
     * On 25/12/2026 (run 51758928487) the first HttpEngine request got ERR_NAME_NOT_RESOLVED and the next one resolved. The
     * hypothesis, not proven, is that the DNS of a freshly wiped AVD lags behind sys.boot_completed. The resolution is no part
     * of the pin proof. The wait stays well under the runner's limit for one case (60 s, which also covers the 30 s request).
     */
    private fun awaitDns() {
        val end = SystemClock.uptimeMillis() + 20_000
        while (true) {
            try {
                InetAddress.getByName(host)
                return
            } catch (e: UnknownHostException) {
                if (SystemClock.uptimeMillis() > end) throw AssertionError("the AVD did not resolve the lab host in 20 s", e)
                SystemClock.sleep(1000)
            }
        }
    }

    private fun url(case: String) = "https://$host/d07e/$run/$case"

    private fun section(pin: String, backup: String) =
        """{"version":"1","expiration":"${LocalDate.now().plusDays(30)}","domains":[{"host":"$host","includeSubdomains":false,""" +
            """"pins":["$pin"],"backupPins":["$backup"]}]}"""

    private fun cronetPins(pin: String, backup: String) = SentomaruCronetPins.fromProfileSection(section(pin, backup))

    private fun networkPins(pin: String, backup: String) = SentomaruNetworkPins.fromProfileSection(section(pin, backup))

    @android.annotation.TargetApi(34) // asserted at the top: the AVD of the track is API 34
    private fun httpEngineGet(pins: SentomaruCronetPins, url: String): Pair<Int?, String?> {
        assertTrue("HttpEngine needs API 34; the AVD of the track is API 34", Build.VERSION.SDK_INT >= 34)
        val builder = HttpEngine.Builder(instrumentation.targetContext).setEnablePublicKeyPinningBypassForLocalTrustAnchors(false)
        var added = 0
        pins.forEachPin { h, sha256, sub, date -> builder.addPublicKeyPins(h, sha256, sub, date.toInstant()); added++ }
        assertEquals("one domain of pins given to HttpEngine", 1, added)
        val engine = builder.build()
        val executor = Executors.newSingleThreadExecutor()
        val status = AtomicReference<Int?>()
        val error = AtomicReference<String?>()
        val done = CountDownLatch(1)
        val callback = object : UrlRequest.Callback {
            override fun onRedirectReceived(request: UrlRequest, info: UrlResponseInfo, newLocationUrl: String) {
                error.set("redirect"); request.cancel()
            }
            override fun onResponseStarted(request: UrlRequest, info: UrlResponseInfo) {
                status.set(info.httpStatusCode); request.read(ByteBuffer.allocateDirect(4096))
            }
            override fun onReadCompleted(request: UrlRequest, info: UrlResponseInfo, buffer: ByteBuffer) {
                buffer.clear(); request.read(buffer)
            }
            override fun onSucceeded(request: UrlRequest, info: UrlResponseInfo) { done.countDown() }
            override fun onFailed(request: UrlRequest, info: UrlResponseInfo?, e: HttpException) {
                error.set(e.message ?: e.javaClass.simpleName); done.countDown()
            }
            override fun onCanceled(request: UrlRequest, info: UrlResponseInfo?) {
                if (error.get() == null) error.set("canceled"); done.countDown()
            }
        }
        try {
            engine.newUrlRequestBuilder(url, executor, callback).build().start()
            assertTrue("HttpEngine gave no answer in 30 s", done.await(30, TimeUnit.SECONDS))
        } finally {
            engine.shutdown()
            executor.shutdown()
        }
        return (if (error.get() == null) status.get() else null) to error.get()
    }

    private fun okHttpGet(pins: SentomaruNetworkPins, url: String): Pair<Int?, String?> {
        val client = pins.applyTo(OkHttpClient.Builder()).build()
        return try {
            client.newCall(Request.Builder().url(url).build()).execute().use { it.code to null }
        } catch (e: java.io.IOException) {
            null to e.javaClass.simpleName
        } finally {
            client.dispatcher.executorService.shutdown()
            client.connectionPool.evictAll()
        }
    }

    /** (the page's text, the refusal reason the pinning gave for the page's own URL or null). */
    private fun webViewLoad(pins: SentomaruNetworkPins, url: String): Pair<String, String?> {
        val refused = AtomicReference<String?>()
        val text = AtomicReference("")
        val done = CountDownLatch(1)
        val webPins = SentomaruWebViewPins(pins, onRefused = { reason, _ -> refused.compareAndSet(null, reason) })
        val pinning = SentomaruWebViewPinning(webPins)
        var view: WebView? = null
        instrumentation.runOnMainSync {
            val web = WebView(activity)
            // Off by default in a WebView, and evaluateJavascript then answers null without running: the page's text could never be read.
            web.settings.javaScriptEnabled = true
            web.webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(v: WebView, request: WebResourceRequest): WebResourceResponse? =
                    if (request.isForMainFrame) pinning.shouldInterceptRequest(request) else WebResourceResponse("text/plain", "utf-8", 404, "Not Found", emptyMap(), null)

                override fun onPageFinished(v: WebView, finishedUrl: String) {
                    v.evaluateJavascript("document.body ? document.body.innerText : ''") { value ->
                        text.set(value ?: "null"); done.countDown()
                    }
                }
            }
            activity.addContentView(web, android.view.ViewGroup.LayoutParams(1, 1))
            web.loadUrl(url)
            view = web
        }
        try {
            assertTrue("the WebView did not finish the page in 30 s", done.await(30, TimeUnit.SECONDS))
        } finally {
            instrumentation.runOnMainSync { view?.destroy() }
        }
        return text.get() to refused.get()
    }

    /** The instrumentation output (`INSTRUMENTATION_STATUS: w228pin=...` with `am instrument -r`) and logcat (tag W228PIN). */
    private fun report(case: String, verdict: String, note: String) {
        Log.i(TAG, "$case $verdict $note")
        instrumentation.sendStatus(STATUS_CODE, Bundle().apply { putString("w228pin", "$case $verdict $note") })
    }

    private companion object {
        const val TAG = "W228PIN"
        const val STATUS_CODE = 3 // not one of AndroidJUnitRunner's status codes (1, 0, -1, -2, -3, -4)
        const val LAB_HOST = "lab-pin.sentomaru.com.br"
        const val PIN_ERROR = "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN" // Chromium's net error for a chain without a pinned key
        fun pinOf(text: String) = "sha256/" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(text.toByteArray()))
        val WRONG_A = pinOf("w228 wrong pin A: no key has this SPKI")
        val WRONG_B = pinOf("w228 wrong pin B: no key has this SPKI")
    }
}
