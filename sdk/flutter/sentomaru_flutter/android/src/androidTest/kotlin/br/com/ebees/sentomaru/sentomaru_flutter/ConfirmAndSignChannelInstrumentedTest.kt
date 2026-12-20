package br.com.ebees.sentomaru.sentomaru_flutter

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.Button
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.AndroidJUnit4
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import br.com.ebees.sentomaru.sdk.AndroidInstallationKeys
import br.com.ebees.sentomaru.sdk.AndroidInstallationStore
import br.com.ebees.sentomaru.sdk.AndroidTransactionKeys
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge
import br.com.ebees.sentomaru.sdk.EnrollmentGrant
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import br.com.ebees.sentomaru.sdk.SentomaruTransactionSigner
import br.com.ebees.sentomaru.sdk.TransactionConfirmationActivity
import br.com.ebees.sentomaru.sdk.TransactionKeyChallenge
import br.com.ebees.sentomaru.sdk.TransactionSignature
import br.com.ebees.sentomaru.sdk.TransactionSummary
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Plan 44 F4 (issue 757), Flutter plugin on a real device: the method `txConfirmAndSign` as Dart calls it, through the plugin's
 * channel handler ([SentomaruFlutterTransaction]) and the real [AndroidTransactionPort] (SDK signer, SDK protected screen, system
 * prompt, Keystore). What it adds to the native proof (`sdk/android/perf-app`, TransactionConfirmationInstrumentedTest): the
 * summary and the captions crossing the channel as maps, and every screen outcome arriving in Dart under its closed code.
 *
 * No server and no network: the installation and the transaction key are enrolled locally with a fictitious grant (the bodies
 * are never sent), and the v3 header is checked here with the public key of the enrollment body. Fictitious data only; the keys
 * are deleted at the end. Run by hand with `am instrument` (never in CI: no device); roteiro and
 * record: the F4 Android proof script of the plan (kept with the vendor, not shipped). Results: `f4f=<case> PASS|MEASURED <fixed words>` in the
 * instrumentation output and in logcat (tag `F4F`), never the summary, the header, the key or the signature.
 *
 * K cases need no person. P1 needs one (`-e f4_prompt 1`): tap the confirm button and authenticate; `-e f4_credential 1` makes
 * the key `biometric-or-credential` (a device whose only biometric is Class 2 cannot unlock the key otherwise).
 */
@Suppress("DEPRECATION") // androidx.test.runner.AndroidJUnit4: the runner version the sample host already pins (1.2.0)
@RunWith(AndroidJUnit4::class)
class ConfirmAndSignChannelInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val arguments = InstrumentationRegistry.getArguments()
    private val credential = arguments.getString("f4_credential") == "1"
    private val withPerson = arguments.getString("f4_prompt") == "1"
    private lateinit var host: ConfirmHostActivity
    private var client: SentomaruClient? = null
    private val config = SentomaruConfig(organization = "org-a", app = "app-a", environment = "hml", allowedHosts = setOf("lab.invalid"),
        enrollmentUrl = "https://lab.invalid/v1/org-a/app-a/hml/installations")
    private val summary = mapOf<String, Any?>("amount" to "12.34", "currency" to "BRL", "recipientName" to "Favorecido Fictício de Teste",
        "recipientKey" to "lab-f4@exemplo.invalid", "recipientInstitution" to "Banco Fictício de Teste")
    private val texts = mapOf("title" to "Confirm the payment", "confirm" to "Confirm", "cancel" to "Cancel")
    private val operationId = "f4f-operation-0123456789"

    @Before
    fun start() {
        host = instrumentation.startActivitySync(Intent(instrumentation.targetContext, ConfirmHostActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as ConfirmHostActivity
    }

    @After
    fun stop() {
        client?.let { SentomaruTransactionSigner(it, AndroidTransactionKeys()).discard(); it.reset() }
        onMain { screen()?.finish() }
        host.finish()
    }

    /** FK01: the call opens the SDK's protected screen with the fields and the captions Dart sent; "Cancel" is CANCELLED in Dart. */
    @Test
    fun fk01_theChannelOpensTheProtectedScreenAndCancelIsCancelled() {
        val signer = enrolledSigner().first
        val reply = call(summary, texts, biometricOnly = false)
        val screen = waitForScreen()
        val secure = onMain { screen.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0 }
        val filter = onMain { screen.window.decorView.filterTouchesWhenObscured }
        assertTrue("FLAG_SECURE", secure)
        assertTrue("filterTouchesWhenObscured", filter)
        for (shown in listOf("BRL 12.34", "Favorecido Fictício de Teste", "lab-f4@exemplo.invalid", "Banco Fictício de Teste",
                "Confirm the payment", "Confirm", "Cancel")) {
            assertTrue("missing on the screen", onMain { found(screen, shown) })
        }
        onMain { button(screen, "Cancel").performClick() }
        assertEquals("Transaction:CANCELLED", reply.awaitError())
        assertTrue("the key stays", signer.isEnrolled())
        report("FK01", "PASS", "api=${Build.VERSION.SDK_INT} secure=$secure filterTouches=$filter captions=dart reply=CANCELLED")
    }

    /** FK02: a touch on the confirm button flagged as partly covered ends with SCREEN_OBSCURED in Dart, before any prompt. */
    @Test
    fun fk02_aCoveredTouchIsScreenObscuredInDart() {
        enrolledSigner()
        val reply = call(summary, texts, biometricOnly = false)
        val screen = waitForScreen()
        SystemClock.sleep(900) // past the arming delay: the refusal is the cover, not the delay
        onMain {
            val confirm = button(screen, "Confirm")
            val at = IntArray(2).also { confirm.getLocationInWindow(it) }
            val now = SystemClock.uptimeMillis()
            val down = MotionEvent.obtain(now, now, MotionEvent.ACTION_DOWN, 1,
                arrayOf(MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }),
                arrayOf(MotionEvent.PointerCoords().apply { x = at[0] + confirm.width / 2f; y = at[1] + confirm.height / 2f; pressure = 1f; size = 1f }),
                0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, PARTIALLY_OBSCURED)
            screen.dispatchTouchEvent(down)
            down.recycle()
        }
        assertEquals("Transaction:SCREEN_OBSCURED", reply.awaitError())
        report("FK02", "PASS", "api=${Build.VERSION.SDK_INT} reply=SCREEN_OBSCURED")
    }

    /** FK03: a summary field out of its format is INVALID_SUMMARY and no screen is opened. */
    @Test
    fun fk03_anInvalidSummaryOpensNothing() {
        enrolledSigner()
        val reply = call(summary + ("amount" to "12,34"), emptyMap(), biometricOnly = false)
        assertEquals("Transaction:INVALID_SUMMARY", reply.awaitError())
        SystemClock.sleep(500)
        assertNull("a screen opened", onMain { screen() })
        report("FK03", "PASS", "reply=INVALID_SUMMARY screen=none")
    }

    /** FK04: without a transaction key the call is NOT_ENROLLED and no screen is opened. */
    @Test
    fun fk04_withoutAKeyNothingIsShown() {
        val c = SentomaruClient(config, AndroidInstallationKeys(), AndroidInstallationStore(instrumentation.targetContext, config)).also { client = it }
        c.reset()
        enrollInstallation(c)
        val reply = call(summary, emptyMap())
        assertEquals("Transaction:NOT_ENROLLED", reply.awaitError())
        SystemClock.sleep(500)
        assertNull("a screen opened", onMain { screen() })
        report("FK04", "PASS", "reply=NOT_ENROLLED screen=none")
    }

    /** FP1 (person): confirm, then authenticate. The v3 header from Dart's call verifies over the summary shown, not over another. */
    @Test
    fun fp1_confirmAndAuthenticateReturnsAV3HeaderOverTheShownSummary() {
        assumeTrue("needs a person: -e f4_prompt 1", withPerson)
        val (_, enrollment) = enrolledSigner(strongBiometricOnly = !credential)
        val body = "{\"pix\":{\"valor\":\"12.34\"}}".toByteArray()
        val reply = call(summary, texts, body = body, biometricOnly = !credential)
        val header = reply.awaitValue(120)
        val parts = header.split('.')
        assertEquals("sentomaru-tx-v3", parts[0])
        val dec = Base64.getUrlDecoder()
        val nonce = dec.decode(parts[1]); val issuedAt = parts[2].toLong(); val signature = p1363ToDer(dec.decode(parts[4]))
        val key = publicKeyOf(enrollment)
        fun verifies(s: TransactionSummary) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key); update(TransactionSignature.message(nonce, issuedAt, operationId, body, s.hash()!!)); verify(signature)
        }
        val shown = verifies(TransactionSummary("12.34", "BRL", "Favorecido Fictício de Teste", "lab-f4@exemplo.invalid", "Banco Fictício de Teste"))
        val altered = verifies(TransactionSummary("12.34", "BRL", "Outro Favorecido", "lab-f4@exemplo.invalid", "Banco Fictício de Teste"))
        assertTrue(shown); assertFalse(altered)
        report("FP1", "PASS", "api=${Build.VERSION.SDK_INT} auth=${auth()} v3 verificada=$shown resumo-alterado-verifica=$altered")
    }

    // ---- helpers

    private fun auth() = if (credential) "biometric-or-credential" else "biometric-strong"

    private class Reply : MethodChannel.Result {
        private val done = CountDownLatch(1)
        @Volatile var value: Any? = null
        @Volatile var error: String? = null
        override fun success(result: Any?) { value = result; done.countDown() }
        override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) { error = errorCode; done.countDown() }
        override fun notImplemented() { error = "notImplemented"; done.countDown() }
        fun awaitError(): String {
            assertTrue("no reply within 10 s", done.await(10, TimeUnit.SECONDS))
            assertNull("a value instead of an error", value)
            return error!!
        }
        fun awaitValue(seconds: Long): String {
            assertTrue("no reply within $seconds s (tap the confirm button, then authenticate)", done.await(seconds, TimeUnit.SECONDS))
            assertNull("error: $error", error)
            return assertNotNull(value).let { value as String }
        }
    }

    /** The call exactly as the Dart `confirmAndSign` sends it, through the plugin's handler and the real port. */
    private fun call(summary: Map<String, Any?>, texts: Map<String, String>, body: ByteArray = "{}".toByteArray(),
                     biometricOnly: Boolean = true): Reply {
        val c = client!!
        val channel = SentomaruFlutterTransaction({ AndroidTransactionPort(c, { host }) }, { it.run() })
        val reply = Reply()
        val args = HashMap<String, Any?>().apply {
            put("operationId", operationId); put("body", body); put("summary", summary); put("biometricOnly", biometricOnly)
            if (texts.isNotEmpty()) put("texts", texts)
        }
        channel.onMethodCall(MethodCall("txConfirmAndSign", args), reply)
        return reply
    }

    private fun enrollInstallation(c: SentomaruClient) {
        c.enroll(EnrollmentChallenge("33333333-4444-4555-8666-777777777777", Base64.getEncoder().encodeToString(ByteArray(32) { 11 }),
            ByteArray(32) { 22 }, Instant.now().plusSeconds(300))) {
            EnrollmentGrant("88888888-9999-4aaa-8bbb-cccccccccccc", "33333333-4444-4555-8666-777777777777",
                "88888888-9999-4aaa-8bbb-cccccccccccc", "hardware", "verified")
        }
    }

    /**
     * The K cases never reach the prompt, so their key is `biometric-or-credential` (a strong-biometric-only key cannot be made on a
     * device whose only biometric is Class 2, such as the lab device); FP1 follows `-e f4_credential`.
     */
    private fun enrolledSigner(strongBiometricOnly: Boolean = false): Pair<SentomaruTransactionSigner, ByteArray> {
        val c = SentomaruClient(config, AndroidInstallationKeys(), AndroidInstallationStore(instrumentation.targetContext, config)).also { client = it }
        c.reset()
        enrollInstallation(c)
        val signer = SentomaruTransactionSigner(c, AndroidTransactionKeys())
        val id = "44444444-5555-4666-8777-888888888888"
        val body = signer.prepareEnrollment(TransactionKeyChallenge(id, id, ByteArray(32) { 22 }, Instant.now().plusSeconds(300)),
            strongBox = false, strongBiometricOnly = strongBiometricOnly)
        signer.commitEnrollment()
        return signer to body
    }

    private fun screen(): TransactionConfirmationActivity? =
        ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).filterIsInstance<TransactionConfirmationActivity>().firstOrNull()

    private fun waitForScreen(): TransactionConfirmationActivity {
        val deadline = SystemClock.uptimeMillis() + 5_000
        while (SystemClock.uptimeMillis() < deadline) {
            instrumentation.waitForIdleSync()
            onMain { screen() }?.let { return it }
            SystemClock.sleep(100)
        }
        throw AssertionError("the confirmation screen did not open")
    }

    private fun found(activity: Activity, text: String): Boolean =
        ArrayList<View>().also { activity.window.decorView.findViewsWithText(it, text, View.FIND_VIEWS_WITH_TEXT) }.isNotEmpty()

    private fun button(activity: Activity, text: String): Button =
        ArrayList<View>().also { activity.window.decorView.findViewsWithText(it, text, View.FIND_VIEWS_WITH_TEXT) }
            .filterIsInstance<Button>().single { it.text.toString() == text }

    private fun publicKeyOf(body: ByteArray): java.security.PublicKey {
        val b64 = Regex("\"publicKey\":\"([^\"]+)\"").find(String(body))!!.groupValues[1]
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(b64)))
    }

    /** IEEE P1363 `r || s` (64 bytes) to DER, for `Signature.verify`. */
    private fun p1363ToDer(raw: ByteArray): ByteArray {
        fun integer(part: ByteArray): ByteArray {
            var v = part.dropWhile { it == 0.toByte() }.toByteArray()
            if (v.isEmpty()) v = byteArrayOf(0)
            if (v[0] < 0) v = byteArrayOf(0) + v
            return byteArrayOf(0x02, v.size.toByte()) + v
        }
        val seq = integer(raw.copyOfRange(0, 32)) + integer(raw.copyOfRange(32, 64))
        return byteArrayOf(0x30, seq.size.toByte()) + seq
    }

    private fun report(id: String, verdict: String, note: String) {
        Log.i(TAG, "$id $verdict $note")
        instrumentation.sendStatus(STATUS_CODE, Bundle().apply { putString("f4f", "$id $verdict $note") })
    }

    private fun <T> onMain(block: () -> T): T {
        var out: Result<T>? = null
        instrumentation.runOnMainSync { out = runCatching(block) }
        return out!!.getOrThrow()
    }

    private companion object {
        const val TAG = "F4F"
        const val STATUS_CODE = 3 // not one of AndroidJUnitRunner's status codes (1, 0, -1, -2, -3, -4)
        const val PARTIALLY_OBSCURED = 0x2 // MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED (API 29), the stable platform value
    }
}
