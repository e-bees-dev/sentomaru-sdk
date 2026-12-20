package br.com.ebees.sentomaru.sdk

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import br.com.ebees.sentomaru.signals.ScreenShield
import java.security.SecureRandom
import java.security.Signature
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/** Plan 44 F4: how the SDK's confirmation screen ended. Only [CONFIRMED] lets [SentomaruTransactionSigner.confirmAndSign] sign. */
enum class ConfirmationOutcome {
    CONFIRMED,
    /** The person pressed "Cancelar", went back or left the screen. Recoverable: nothing was signed. */
    CANCELLED,
    /** The confirm button was touched while another window covered it, or the screen could not be protected. Recoverable. */
    SCREEN_OBSCURED,
}

/**
 * Port of the SDK's confirmation screen (the Android twin of the Swift `TransactionConfirming`). The production implementation
 * is [ProtectedTransactionConfirmation]; tests use their own. [confirm] is called once per signature with the already normalized
 * summary, and the implementation calls [onOutcome] once, on any thread.
 */
fun interface TransactionConfirming {
    fun confirm(summary: TransactionSummary, onOutcome: (ConfirmationOutcome) -> Unit)
}

/**
 * Texts of the confirmation screen. The defaults are Portuguese; the app passes its own for other languages. The texts are
 * captions only: the values on the screen come from the [TransactionSummary] fields and nothing else (K06), and the amount is
 * shown as `currency amount` with the canonical `1250.00`, never reformatted, so what is shown is what is signed.
 */
data class ConfirmationTexts @JvmOverloads constructor(
    val title: String = "Confirme a operação",
    val amount: String = "Valor",
    val recipient: String = "Favorecido",
    val key: String = "Chave",
    val institution: String = "Instituição",
    val confirm: String = "Confirmar",
    val cancel: String = "Cancelar",
)

/** The decisions of the confirmation screen, kept apart from the Activity so that they are tested without a device. */
internal object ConfirmationRules {
    /** The confirm button answers only this long after the screen is shown: a tap aimed at the app's own screen does not land on it. */
    const val ARM_DELAY_MS = 600L
    /** `MotionEvent.FLAG_WINDOW_IS_OBSCURED` (API 9) and `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` (API 29): the platform's stable values. */
    const val FLAG_WINDOW_IS_OBSCURED = 0x1
    const val FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2
    const val RECENTS_SCREENSHOT_MIN_SDK = 33

    enum class Touch { PASS, IGNORE, REFUSE_OBSCURED }

    /**
     * A touch on the confirm button: covered (fully or partly) by another window = refuse, decision Q-F4-3 (recusar no
     * aparelho; a mark signed by the app would only be `client_observed`); before the button is armed = swallowed; else it goes
     * to the button. Touches outside the button (cancel, scrolling) always pass.
     */
    fun touch(onConfirmButton: Boolean, armed: Boolean, flags: Int): Touch = when {
        !onConfirmButton -> Touch.PASS
        flags and (FLAG_WINDOW_IS_OBSCURED or FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0 -> Touch.REFUSE_OBSCURED
        !armed -> Touch.IGNORE
        else -> Touch.PASS
    }

    /** The rows drawn on the screen, caption and value: a function of the summary fields only (K06). */
    fun rows(summary: TransactionSummary, texts: ConfirmationTexts): List<Pair<String, String>> = buildList {
        add(texts.amount to summary.currency + " " + summary.amount)
        add(texts.recipient to summary.recipientName)
        add(texts.key to summary.recipientKey)
        summary.recipientInstitution?.let { add(texts.institution to it) }
    }

    /** A protected screen needs at least `FLAG_SECURE`; without it the screen is not shown and nothing is signed. */
    fun protectedEnough(secure: Boolean): Boolean = secure
}

/**
 * The summaries waiting for their screen, in this process only. The Intent that opens the screen carries a random token, never
 * the summary: Intent extras go through the system and may outlive the call (task records), and the summary is personal data.
 * A screen recreated after the process died finds no entry and closes: nothing is shown, nothing is signed.
 */
internal object ConfirmationRegistry {
    class Pending(val summary: TransactionSummary, val texts: ConfirmationTexts, val onOutcome: (ConfirmationOutcome) -> Unit)

    private val pending = ConcurrentHashMap<String, Pending>()
    private val random = SecureRandom()

    fun put(entry: Pending): String {
        val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16).also { random.nextBytes(it) })
        pending[token] = entry
        return token
    }

    fun take(token: String?): Pending? = token?.let { pending.remove(it) }

    internal fun size(): Int = pending.size
}

/**
 * Plan 44 F4 (G27), Android: the SDK's own confirmation screen ([TransactionConfirmationActivity]), opened over [activity]. The
 * screen, not the app, draws the summary and applies the marks by itself (the `ui-shield` of the `protect` CLI may not have run
 * on the app):
 * - `FLAG_SECURE` (screenshots refused, recordings blank) and, at API 33+, no recents thumbnail; without `FLAG_SECURE` the
 *   screen refuses to show ([ConfirmationOutcome.SCREEN_OBSCURED]);
 * - at API 31+, other apps' overlay windows hidden while it is in front, only if the APP declares the normal permission
 *   `HIDE_OVERLAY_WINDOWS` (the SDK manifest declares no permission);
 * - a touch on the confirm button covered by another window, fully or partly, ends the screen with `SCREEN_OBSCURED`: no prompt;
 * - at API 34+, the screen is accessibility-data-sensitive: a service that does not declare itself an accessibility tool does
 *   not read it nor act on it;
 * - the confirm button is armed only after [ConfirmationRules.ARM_DELAY_MS]; leaving the screen cancels.
 *
 * LIMIT: below API 31 an overlay is not hidden (only the covered-touch refusal holds); below API 34 a non-tool accessibility
 * service reads and taps the screen (the key still needs the person). A hook inside the app's process can change the fields
 * between the screen and the signature. Nothing here proves that the person read the screen.
 */
class ProtectedTransactionConfirmation @JvmOverloads constructor(
    private val activity: Activity,
    private val texts: ConfirmationTexts = ConfirmationTexts(),
) : TransactionConfirming {
    override fun confirm(summary: TransactionSummary, onOutcome: (ConfirmationOutcome) -> Unit) {
        val token = ConfirmationRegistry.put(ConfirmationRegistry.Pending(summary, texts, onOutcome))
        val start = Runnable {
            try {
                activity.startActivity(Intent(activity, TransactionConfirmationActivity::class.java)
                    .putExtra(TransactionConfirmationActivity.EXTRA_TOKEN, token))
            } catch (_: RuntimeException) { // activity gone or the SDK activity missing from the merged manifest
                ConfirmationRegistry.take(token)?.onOutcome?.invoke(ConfirmationOutcome.CANCELLED)
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) start.run() else activity.runOnUiThread(start)
    }
}

/** The screen behind [ProtectedTransactionConfirmation]. Not exported; opened only by the SDK with a token of this process. */
class TransactionConfirmationActivity : Activity() {
    private var entry: ConfirmationRegistry.Pending? = null
    private var outcome: ConfirmationOutcome? = null
    private var armed = false
    private var confirmButton: Button? = null
    private val main = Handler(Looper.getMainLooper())
    private val arm = Runnable { armed = true; confirmButton?.isEnabled = true }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The marks come before any content is set: the first frame is already marked.
        val shield = ScreenShield.protect(window)
        if (Build.VERSION.SDK_INT >= ConfirmationRules.RECENTS_SCREENSHOT_MIN_SDK) setRecentsScreenshotEnabled(false)
        entry = ConfirmationRegistry.take(intent?.getStringExtra(EXTRA_TOKEN))
        val current = entry ?: return finish() // recreated without its call (process death): nothing to show, no one to answer
        if (!ConfirmationRules.protectedEnough(shield.secure)) return end(ConfirmationOutcome.SCREEN_OBSCURED)
        setContentView(content(current))
    }

    private fun content(current: ConfirmationRegistry.Pending): View {
        val padding = (24 * resources.displayMetrics.density).toInt()
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(padding, padding, padding, padding)
        }
        column.addView(TextView(this).apply { text = current.texts.title; textSize = 22f })
        for ((caption, value) in ConfirmationRules.rows(current.summary, current.texts)) {
            column.addView(TextView(this).apply { text = caption; textSize = 13f; setPadding(0, padding / 2, 0, 0) })
            column.addView(TextView(this).apply { text = value; textSize = 18f; setTextIsSelectable(false) })
        }
        confirmButton = Button(this).apply {
            text = current.texts.confirm
            isEnabled = false
            filterTouchesWhenObscured = true // defence in depth: dispatchTouchEvent below refuses a covered touch first
            setOnClickListener { if (armed) end(ConfirmationOutcome.CONFIRMED) }
        }
        column.addView(confirmButton)
        column.addView(Button(this).apply {
            text = current.texts.cancel
            setOnClickListener { end(ConfirmationOutcome.CANCELLED) }
        })
        return ScrollView(this).apply { addView(column) }
    }

    override fun onResume() {
        super.onResume()
        if (!armed) { main.removeCallbacks(arm); main.postDelayed(arm, ConfirmationRules.ARM_DELAY_MS) }
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        val button = confirmButton
        val onButton = button != null && Rect().also { button.getGlobalVisibleRect(it) }
            .contains(event.x.toInt(), event.y.toInt()) // both in this window's coordinates
        return when (ConfirmationRules.touch(onButton, armed, event.flags)) {
            ConfirmationRules.Touch.REFUSE_OBSCURED -> { end(ConfirmationOutcome.SCREEN_OBSCURED); true }
            ConfirmationRules.Touch.IGNORE -> true
            ConfirmationRules.Touch.PASS -> super.dispatchTouchEvent(event)
        }
    }

    @Deprecated("Back from the platform before API 33; later the default back finishes and onDestroy answers CANCELLED")
    @Suppress("DEPRECATION")
    override fun onBackPressed() { end(ConfirmationOutcome.CANCELLED) }

    override fun onStop() {
        super.onStop()
        // Leaving the screen (home, another app, a call) cancels: a confirmation is never resumed later.
        if (!isChangingConfigurations && outcome == null && entry != null) end(ConfirmationOutcome.CANCELLED)
    }

    private fun end(result: ConfirmationOutcome) {
        if (outcome != null) return
        outcome = result
        main.removeCallbacks(arm)
        finish()
    }

    override fun onDestroy() {
        super.onDestroy()
        main.removeCallbacks(arm)
        // Answered after the screen is gone, so the system prompt that may follow is not drawn over it.
        val current = entry ?: return
        entry = null
        val result = outcome ?: ConfirmationOutcome.CANCELLED
        main.post { current.onOutcome(result) }
    }

    companion object {
        internal const val EXTRA_TOKEN = "br.com.ebees.sentomaru.sdk.CONFIRMATION_TOKEN"
    }
}

/**
 * The platform `android.hardware.biometrics.BiometricPrompt` (API 28+, no `androidx.biometric` dependency) with the transaction
 * key in a `CryptoObject`. The APP declares the normal permission `USE_BIOMETRIC`; without it the prompt does not open and the
 * answer is [TransactionError.Unavailable] with [PERMISSION_MISSING].
 *
 * [allowDeviceCredential]: false (default) = Class 3 (strong) biometrics only, the class the displayed-summary rule asks for on
 * Android (decision Q-F4-4). true = also the device PIN, pattern or password, at API 30+ only and only for a key enrolled
 * with `strongBiometricOnly = false` (`biometric-or-credential`): such a signature verifies, but an enforced
 * `requiresDisplayedSummary` rule refuses it (`403 tx-key-auth-not-hardware-enforced`), and a PIN prompt can be imitated by an
 * overlay (F4-12). A device with only Class 2 (weak) biometrics, such as face unlock on many phones, cannot unlock the key with
 * them: with `false` the prompt answers [TransactionError.NoUserAuthentication]; with `true` it asks for the credential.
 */
class PlatformBiometricAuthenticator @JvmOverloads constructor(
    private val context: Context,
    private val title: String = "Confirmar a operação",
    private val negative: String = "Cancelar",
    private val allowDeviceCredential: Boolean = false,
) : TransactionAuthenticator {
    @SuppressLint("MissingPermission") // the app declares USE_BIOMETRIC; without it the SecurityException below answers
    override fun authenticate(signature: Signature, onAuthenticated: (Signature) -> Unit, onError: (TransactionError) -> Unit) {
        val once = AtomicBoolean()
        fun fail(error: TransactionError) { if (once.compareAndSet(false, true)) onError(error) }
        fun ok(value: Signature) { if (once.compareAndSet(false, true)) onAuthenticated(value) }
        val executor = context.mainExecutor
        try {
            val builder = BiometricPrompt.Builder(context).setTitle(title)
            val credential = allowDeviceCredential && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    (if (credential) BiometricManager.Authenticators.DEVICE_CREDENTIAL else 0))
            }
            // With the device credential the system draws its own way back; without it a negative button is mandatory.
            if (!credential) builder.setNegativeButton(negative, executor) { _, _ -> fail(TransactionError.Cancelled()) }
            builder.build().authenticate(BiometricPrompt.CryptoObject(signature), CancellationSignal(), executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val authenticated = result.cryptoObject?.signature
                        if (authenticated == null) fail(TransactionError.SigningFailed()) else ok(authenticated)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        fail(BiometricErrors.map(errorCode)) // the platform text is never passed on
                    }
                })
        } catch (_: SecurityException) {
            fail(TransactionError.Unavailable(PERMISSION_MISSING))
        } catch (_: IllegalArgumentException) { // an authenticator combination this platform refuses
            fail(TransactionError.Unavailable(UNSUPPORTED))
        }
    }

    companion object {
        /** [TransactionError.Unavailable.platformCode] when the app does not declare `USE_BIOMETRIC`. */
        const val PERMISSION_MISSING = -1
        /** [TransactionError.Unavailable.platformCode] when the platform refused the prompt's authenticator combination. */
        const val UNSUPPORTED = -2
    }
}
