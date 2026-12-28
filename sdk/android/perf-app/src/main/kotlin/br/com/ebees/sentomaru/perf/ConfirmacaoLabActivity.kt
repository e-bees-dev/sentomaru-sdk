package br.com.ebees.sentomaru.perf

import android.app.Activity
import android.app.Application
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.ViewTreeObserver
import android.widget.Button
import android.widget.FrameLayout
import br.com.ebees.sentomaru.sdk.ConfirmationOutcome
import br.com.ebees.sentomaru.sdk.ProtectedTransactionConfirmation
import br.com.ebees.sentomaru.sdk.TransactionSummary

/**
 * Plano 44, F4-1, frente H do w249 (lab only): the target of the A01 to A04 cases of `verification/run_plano44_lab_tecnicas.py`
 * (target `confirmacao`). It opens the SDK's real confirmation screen ([ProtectedTransactionConfirmation], default texts) over a
 * fictitious summary and logs, from outside the SDK (the published module is not touched), what happened to that screen:
 *
 * - with the extra `controle=1`, first an UNPROTECTED button labelled `Confirmar` (the positive control: the lab accessibility
 *   service must find and tap it, or it is not working): `control=shown`, then `control=clicked` on its first click; the button
 *   is then removed and the SDK screen asked for 3 s later, so the service's follow-up gesture never lands on the SDK screen;
 * - `asked=true api=<n>` when the SDK screen is asked for;
 * - the SDK screen's lifecycle, read with [Application.ActivityLifecycleCallbacks] in this process: `sdk=resumed`,
 *   `sdk=focus value=<bool>` (its window gained or lost input focus), `sdk=paused finishing=<bool>` (true: the screen ended itself,
 *   by its buttons or back; false: something else covered it, and the SDK then cancels in onStop), `sdk=stopped`, `sdk=destroyed`;
 * - `outcome=<CONFIRMED|CANCELLED|SCREEN_OBSCURED>` once.
 *
 * Fixed codes only (never the summary). Nothing is signed: no key, no client, no network. Exported only so the lab harness can
 * start it with `am start -n`; the perf app is never published.
 */
class ConfirmacaoLabActivity : Activity() {
    private var asked = false
    private var control = false
    private val main = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        asked = savedInstanceState?.getBoolean(ASKED) ?: false
        control = !asked && intent?.getStringExtra("controle") == "1"
        watchSdkScreen(application)
        val frame = FrameLayout(this)
        setContentView(frame)
        if (control) {
            frame.addView(Button(this).apply {
                text = CONTROL_LABEL
                setOnClickListener {
                    if (!control) return@setOnClickListener
                    control = false
                    Log.i(TAG, "control=clicked")
                    frame.removeAllViews()
                    main.postDelayed({ ask() }, CONTROL_TO_SCREEN_MS)
                }
            }, FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, android.view.Gravity.CENTER))
            Log.i(TAG, "control=shown")
        }
    }

    override fun onResume() {
        super.onResume()
        if (!control) ask()
    }

    private fun ask() {
        if (asked || isFinishing) return
        asked = true
        Log.i(TAG, "asked=true api=${Build.VERSION.SDK_INT}")
        ProtectedTransactionConfirmation(this).confirm(SUMMARY) { outcome: ConfirmationOutcome ->
            Log.i(TAG, "outcome=${outcome.name}")
            finish()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(ASKED, asked)
    }

    override fun onDestroy() {
        super.onDestroy()
        main.removeCallbacksAndMessages(null)
    }

    companion object {
        const val TAG = "SentomaruLabConfirmacao"
        const val CONTROL_LABEL = "Confirmar"
        const val SDK_SCREEN = "br.com.ebees.sentomaru.sdk.TransactionConfirmationActivity"
        private const val ASKED = "asked"
        private const val CONTROL_TO_SCREEN_MS = 3_000L
        // The same fictitious summary as TransactionConfirmationInstrumentedTest: no real person, key or bank.
        val SUMMARY = TransactionSummary("12.34", "BRL", "Favorecido Fictício de Teste", "lab-f4@exemplo.invalid", "Banco Fictício de Teste")
        @Volatile private var watching = false
        private val listening = java.util.WeakHashMap<Activity, Boolean>()

        /** Logs the SDK screen's lifecycle and window focus (registered once per process). */
        fun watchSdkScreen(app: Application) {
            if (watching) return
            watching = true
            app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
                private fun sdk(a: Activity) = a.javaClass.name == SDK_SCREEN
                override fun onActivityResumed(a: Activity) {
                    if (!sdk(a)) return
                    Log.i(TAG, "sdk=resumed")
                    val decor = a.window.decorView
                    if (decor.hasWindowFocus()) Log.i(TAG, "sdk=focus value=true")
                    // one listener per SDK screen (K3): a second resume of the same screen must not log every change twice
                    if (listening.put(a, true) == null)
                        decor.viewTreeObserver.addOnWindowFocusChangeListener(ViewTreeObserver.OnWindowFocusChangeListener { has ->
                            Log.i(TAG, "sdk=focus value=$has")
                        })
                }
                override fun onActivityPaused(a: Activity) { if (sdk(a)) Log.i(TAG, "sdk=paused finishing=${a.isFinishing}") }
                override fun onActivityStopped(a: Activity) { if (sdk(a)) Log.i(TAG, "sdk=stopped") }
                override fun onActivityDestroyed(a: Activity) { if (sdk(a)) Log.i(TAG, "sdk=destroyed") }
                override fun onActivityCreated(a: Activity, b: Bundle?) {}
                override fun onActivityStarted(a: Activity) {}
                override fun onActivitySaveInstanceState(a: Activity, b: Bundle) {}
            })
        }
    }
}
