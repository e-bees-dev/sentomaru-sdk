package br.com.ebees.sentomaru.perf

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.util.Log
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.Button
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import br.com.ebees.sentomaru.sdk.AndroidInstallationKeys
import br.com.ebees.sentomaru.sdk.AndroidInstallationStore
import br.com.ebees.sentomaru.sdk.AndroidTransactionKeys
import br.com.ebees.sentomaru.sdk.ConfirmationOutcome
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge
import br.com.ebees.sentomaru.sdk.EnrollmentGrant
import br.com.ebees.sentomaru.sdk.PlatformBiometricAuthenticator
import br.com.ebees.sentomaru.sdk.ProtectedTransactionConfirmation
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import br.com.ebees.sentomaru.sdk.SentomaruTransactionSigner
import br.com.ebees.sentomaru.sdk.TransactionConfirmationActivity
import br.com.ebees.sentomaru.sdk.TransactionError
import br.com.ebees.sentomaru.sdk.TransactionKeyChallenge
import br.com.ebees.sentomaru.sdk.TransactionSignature
import br.com.ebees.sentomaru.sdk.TransactionSummary
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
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
 * Plan 44 F4 (G27), Android: the SDK's confirmation screen and the v3 signature on a real device. Roteiro and expected lines:
 * the F4 Android proof script of the plan (kept with the vendor, not shipped). Hosted by the perf lab app (BaselineActivity, which never touches the SDK), compiled
 * in CI with `assembleDebugAndroidTest`; run by the owner with `am instrument` (never in CI: no device). No server, no network:
 * the enrollment body is built and never sent, the header is checked here with the public key of that body. Fictitious data
 * only; the keys are deleted at the end. Results go to the instrumentation output (`f4a=<case> PASS|MEASURED <fixed words>`) and to
 * logcat (tag `F4A`): never the summary, the header, the key or the signature. A failure is the runner's own FAILURES line.
 *
 * K cases need no person. P cases need one (`-e f4_prompt 1`): tap "Confirmar" and authenticate, or cancel when asked;
 * `-e f4_credential 1` makes the key `biometric-or-credential` and lets the prompt take the device PIN (a device whose only
 * biometric is Class 2, such as face unlock, cannot unlock the key otherwise).
 */
@RunWith(AndroidJUnit4::class)
class TransactionConfirmationInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val arguments = InstrumentationRegistry.getArguments()
    private val credential = arguments.getString("f4_credential") == "1"
    private val withPerson = arguments.getString("f4_prompt") == "1"
    private lateinit var host: Activity
    private val summary = TransactionSummary("12.34", "BRL", "Favorecido Fictício de Teste", "lab-f4@exemplo.invalid", "Banco Fictício de Teste")
    private val config = SentomaruConfig(organization = "org-a", app = "app-a", environment = "hml", allowedHosts = setOf("lab.invalid"),
        enrollmentUrl = "https://lab.invalid/v1/org-a/app-a/hml/installations")
    private var client: SentomaruClient? = null

    @Before
    fun start() {
        host = instrumentation.startActivitySync(Intent(instrumentation.targetContext, BaselineActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    @After
    fun stop() {
        client?.let { SentomaruTransactionSigner(it, AndroidTransactionKeys()).discard(); it.reset() }
        onMain { screen()?.finish() }
        host.finish()
    }

    // ---- K: the screen, no person

    /** K01 on the device: marks of the SDK screen and the rows drawn from the fields. */
    @Test
    fun k01_theScreenIsMarkedAndShowsTheFields() {
        val outcome = open()
        val screen = waitForScreen()
        val (secure, filter, sensitive) = onMain {
            Triple(screen.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0,
                screen.window.decorView.filterTouchesWhenObscured,
                if (Build.VERSION.SDK_INT >= 34) screen.window.decorView.isAccessibilityDataSensitive else null)
        }
        assertTrue("FLAG_SECURE", secure)
        assertTrue("filterTouchesWhenObscured on the root", filter)
        if (sensitive != null) assertTrue("accessibility data sensitive at API 34+", sensitive)
        for (shown in listOf("BRL 12.34", summary.recipientName, summary.recipientKey, summary.recipientInstitution!!)) {
            assertTrue("a row is missing", onMain { found(screen, shown) })
        }
        report("K01", "PASS", "api=${Build.VERSION.SDK_INT} secure=$secure filterTouches=$filter a11ySensitive=${sensitive ?: "n/a"}")
        onMain { button(screen, "Cancelar").performClick() }
        assertEquals(ConfirmationOutcome.CANCELLED, outcome.await())
    }

    /** K02 on the device: a touch on "Confirmar" flagged as partly covered ends the screen with SCREEN_OBSCURED, before any prompt. */
    @Test
    fun k02_aCoveredTouchOnConfirmIsRefused() {
        val outcome = open()
        val screen = waitForScreen()
        SystemClock.sleep(900) // armed: the refusal is not the arming delay
        onMain {
            val confirm = button(screen, "Confirmar")
            val at = IntArray(2).also { confirm.getLocationInWindow(it) }
            val x = at[0] + confirm.width / 2f
            val y = at[1] + confirm.height / 2f
            val now = SystemClock.uptimeMillis()
            val down = MotionEvent.obtain(now, now, MotionEvent.ACTION_DOWN, 1,
                arrayOf(MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }),
                arrayOf(MotionEvent.PointerCoords().apply { this.x = x; this.y = y; pressure = 1f; size = 1f }),
                0, 0, 1f, 1f, 0, 0, android.view.InputDevice.SOURCE_TOUCHSCREEN, PARTIALLY_OBSCURED)
            screen.dispatchTouchEvent(down)
            down.recycle()
        }
        assertEquals(ConfirmationOutcome.SCREEN_OBSCURED, outcome.await())
        report("K02", "PASS", "api=${Build.VERSION.SDK_INT} outcome=SCREEN_OBSCURED")
    }

    /** K07: "Confirmar" does nothing before the arming delay, and confirms after it. */
    @Test
    fun k07_confirmIsArmedOnlyAfterTheDelay() {
        val outcome = open()
        val screen = waitForScreen()
        onMain { button(screen, "Confirmar").performClick() }
        assertNull("confirmed before arming", outcome.poll(300))
        SystemClock.sleep(900)
        onMain { button(screen, "Confirmar").performClick() }
        assertEquals(ConfirmationOutcome.CONFIRMED, outcome.await())
        report("K07", "PASS", "armDelay")
    }

    /** K05: the home button (the screen stops) cancels; the screen is not left behind to be confirmed later. */
    @Test
    fun k05_leavingTheScreenCancels() {
        val outcome = open()
        val screen = waitForScreen()
        onMain { screen.moveTaskToBack(true) }
        assertEquals(ConfirmationOutcome.CANCELLED, outcome.await())
        report("K05", "PASS", "leave=CANCELLED")
    }

    /**
     * K08 (w204 measurement, no person): how long the protected screen takes to be on screen (confirm() to RESUMED with FLAG_SECURE
     * applied), over [K08_RUNS] opens after one warm-up, and whether this device supports Android Protected Confirmation
     * (`ConfirmationPrompt.isSupported`, studied and not used). Measured, never asserted against a target.
     */
    @Test
    fun k08_openLatencyAndProtectedConfirmationSupport() {
        val samples = ArrayList<Double>()
        for (run in 0..K08_RUNS) {
            val started = SystemClock.elapsedRealtimeNanos()
            val outcome = open()
            val screen = waitForResumedFast()
            val elapsedMs = (SystemClock.elapsedRealtimeNanos() - started) / 1e6
            assertTrue("FLAG_SECURE", onMain { screen.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0 })
            if (run > 0) samples += elapsedMs // run 0 warms the class loading up
            onMain { button(screen, "Cancelar").performClick() }
            assertEquals(ConfirmationOutcome.CANCELLED, outcome.await())
            waitUntilGone()
        }
        samples.sort()
        fun pct(p: Double) = samples[((samples.size - 1) * p).toInt()]
        val apc = if (Build.VERSION.SDK_INT >= 28) android.security.ConfirmationPrompt.isSupported(instrumentation.targetContext).toString() else "n/a"
        report("K08", "MEASURED", "api=${Build.VERSION.SDK_INT} runs=${samples.size} openMs.min=${"%.1f".format(java.util.Locale.ROOT, samples.first())} " +
            "openMs.p50=${"%.1f".format(java.util.Locale.ROOT, pct(0.5))} openMs.p90=${"%.1f".format(java.util.Locale.ROOT, pct(0.9))} openMs.max=${"%.1f".format(java.util.Locale.ROOT, samples.last())} " +
            "apcSupported=$apc")
    }

    private fun waitForResumedFast(): TransactionConfirmationActivity {
        val deadline = SystemClock.uptimeMillis() + 5_000
        while (SystemClock.uptimeMillis() < deadline) {
            onMain { screen() }?.let { return it }
            SystemClock.sleep(2)
        }
        throw AssertionError("the confirmation screen did not open")
    }

    private fun waitUntilGone() {
        val deadline = SystemClock.uptimeMillis() + 5_000
        while (SystemClock.uptimeMillis() < deadline && onMain { screen() } != null) SystemClock.sleep(20)
        instrumentation.waitForIdleSync()
    }

    // ---- P: the whole path with the Keystore key and the system prompt, with a person

    /** P1: tap "Confirmar", then authenticate. The v3 header verifies over the hash of the summary shown and not over another one. */
    @Test
    fun p1_confirmAndAuthenticateSignsV3OverTheShownSummary() {
        assumeTrue("needs a person: -e f4_prompt 1", withPerson)
        val (signer, enrollment) = enrolledSigner()
        val operationId = "f4a-operation-0123456789"
        val body = "{\"pix\":{\"valor\":\"12.34\"}}".toByteArray()
        val (header, error) = confirmAndSign(signer, operationId, body, waitSeconds = 120)
        assertNull("error: ${error?.code} (tap Confirmar, then authenticate within 120 s)", error)
        val parts = header!!.split('.')
        assertEquals("sentomaru-tx-v3", parts[0])
        val dec = Base64.getUrlDecoder()
        val nonce = dec.decode(parts[1]); val issuedAt = parts[2].toLong(); val signature = p1363ToDer(dec.decode(parts[4]))
        val key = publicKeyOf(enrollment)
        fun verifies(hash: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key); update(TransactionSignature.message(nonce, issuedAt, operationId, body, hash)); verify(signature)
        }
        val shown = verifies(summary.hash()!!)
        val altered = verifies(TransactionSummary("12.34", "BRL", "Outro Favorecido", "lab-f4@exemplo.invalid", "Banco Fictício de Teste").hash()!!)
        assertTrue(shown); assertFalse(altered)
        report("P1", "PASS", "api=${Build.VERSION.SDK_INT} auth=${auth()} v3 verificada=$shown resumo-alterado-verifica=$altered")
    }

    /** P2: tap "Cancelar" on the screen: no prompt, TxCancelled, the key stays. */
    @Test
    fun p2_cancelOnTheScreenOpensNoPrompt() {
        assumeTrue("needs a person: -e f4_prompt 1", withPerson)
        val (signer, _) = enrolledSigner()
        val (header, error) = confirmAndSign(signer, "f4a-operation-0123456789", "{}".toByteArray(), waitSeconds = 60)
        assertNull(header)
        assertEquals("TxCancelled", error?.code)
        assertTrue(signer.isEnrolled())
        report("P2", "PASS", "code=TxCancelled")
    }

    /** P3: tap "Confirmar", then cancel the system prompt: TxCancelled, recoverable, the key stays. */
    @Test
    fun p3_cancelThePromptAfterConfirming() {
        assumeTrue("needs a person: -e f4_prompt 1", withPerson)
        val (signer, _) = enrolledSigner()
        val (header, error) = confirmAndSign(signer, "f4a-operation-0123456789", "{}".toByteArray(), waitSeconds = 60)
        if (header != null) { report("P3", "MEASURED", "the person authenticated instead of cancelling"); return }
        assertTrue("recoverable: ${error?.code}", error!!.recoverable)
        assertTrue(signer.isEnrolled())
        report("P3", "PASS", "code=${error.code}")
    }

    // ---- helpers

    private fun auth() = if (credential) "biometric-or-credential" else "biometric-strong"

    private fun enrolledSigner(): Pair<SentomaruTransactionSigner, ByteArray> {
        val context = instrumentation.targetContext
        val c = SentomaruClient(config, AndroidInstallationKeys(), AndroidInstallationStore(context, config)).also { client = it }
        c.reset()
        c.enroll(EnrollmentChallenge("33333333-4444-4555-8666-777777777777", Base64.getEncoder().encodeToString(ByteArray(32) { 11 }),
            ByteArray(32) { 22 }, Instant.now().plusSeconds(300))) {
            EnrollmentGrant("88888888-9999-4aaa-8bbb-cccccccccccc", "33333333-4444-4555-8666-777777777777",
                "88888888-9999-4aaa-8bbb-cccccccccccc", "hardware", "verified")
        }
        val signer = SentomaruTransactionSigner(c, AndroidTransactionKeys())
        val id = "44444444-5555-4666-8777-888888888888"
        val body = try {
            signer.prepareEnrollment(TransactionKeyChallenge(id, id, ByteArray(32) { 22 }, Instant.now().plusSeconds(300)),
                strongBox = false, strongBiometricOnly = !credential)
        } catch (e: Exception) {
            report("ENROLL", "MEASURED", "auth=${auth()} keyGeneration=${e.javaClass.simpleName}")
            throw e
        }
        signer.commitEnrollment()
        return signer to body
    }

    private fun confirmAndSign(signer: SentomaruTransactionSigner, operationId: String, body: ByteArray,
                               waitSeconds: Long): Pair<String?, TransactionError?> {
        val done = CountDownLatch(1)
        val header = AtomicReference<String?>()
        val error = AtomicReference<TransactionError?>()
        signer.confirmAndSign(operationId, body, summary, ProtectedTransactionConfirmation(host),
            PlatformBiometricAuthenticator(host, allowDeviceCredential = credential),
            { header.set(it); done.countDown() }, { error.set(it); done.countDown() })
        assertTrue("no answer within $waitSeconds s", done.await(waitSeconds, TimeUnit.SECONDS))
        error.get()?.let { report("RESULT", "MEASURED", "code=${it.code}") }
        return header.get() to error.get()
    }

    private class Outcome {
        private val latch = CountDownLatch(1)
        private val value = AtomicReference<ConfirmationOutcome?>()
        fun set(outcome: ConfirmationOutcome) { value.compareAndSet(null, outcome); latch.countDown() }
        fun await(): ConfirmationOutcome { assertTrue("no outcome within 10 s", latch.await(10, TimeUnit.SECONDS)); return value.get()!! }
        fun poll(millis: Long): ConfirmationOutcome? { latch.await(millis, TimeUnit.MILLISECONDS); return value.get() }
    }

    private fun open(): Outcome {
        val outcome = Outcome()
        ProtectedTransactionConfirmation(host).confirm(summary.normalized()!!) { outcome.set(it) }
        return outcome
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
            .filterIsInstance<Button>().single()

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

    /** Logcat (tag F4A) and the instrumentation output (`INSTRUMENTATION_STATUS: f4a=...` with `am instrument -r`), so the roteiro needs no logcat. */
    private fun report(id: String, verdict: String, note: String) {
        Log.i(TAG, "$id $verdict $note")
        instrumentation.sendStatus(STATUS_CODE, android.os.Bundle().apply { putString("f4a", "$id $verdict $note") })
    }

    private fun <T> onMain(block: () -> T): T {
        var out: Result<T>? = null
        instrumentation.runOnMainSync { out = runCatching(block) }
        return out!!.getOrThrow()
    }

    private companion object {
        const val TAG = "F4A"
        const val K08_RUNS = 10
        const val STATUS_CODE = 3 // not one of AndroidJUnitRunner's status codes (1, 0, -1, -2, -3, -4)
        const val PARTIALLY_OBSCURED = 0x2 // MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED (API 29), the stable platform value
    }
}
