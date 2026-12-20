package br.com.ebees.sentomaru.hybrid

import android.app.Activity
import android.os.Build
import android.view.MotionEvent
import android.view.Window
import android.view.WindowManager
import br.com.ebees.sentomaru.signals.BehaviorMonitor
import br.com.ebees.sentomaru.signals.MalwareListStore
import br.com.ebees.sentomaru.signals.ObscuredTouchMonitor

/**
 * Plan 44 (hybrid parity): the screens a hybrid layer marks (contracts/sdk/hybrid-bridge-v1.json, `markScreen`/`unmarkScreen`).
 * The same rules as the Flutter plugin's own screen marks: the mark is a screen id the app sets while that screen is open,
 * not an Activity class, because a React Native, Capacitor, Cordova or Unity app draws its screens in one Activity.
 *
 * While at least one screen is marked: (1) the touches of the attached Activity go to [ObscuredTouchMonitor] (`overlay`,
 * `synthetic_input`) and [BehaviorMonitor] (cadence, `injectedInputDetected`, `accessibilityAutomationActive`), never those
 * of an unmarked screen; (2) with `secure`, the window gets `FLAG_SECURE` and (API 33) a blank recents snapshot. The touch
 * always goes on to the app: nothing here blocks. The first mark enables the shared [BehaviorMonitor] with the
 * accessibility probe (the opt-in is the act of marking a screen).
 *
 * The layer attaches its current Activity ([attach] on resume, [detach] when it goes away); marks made before that apply
 * when it attaches. [shared] is the one instance the bridges use. `screen_capture` (the screenshot callback, API 34) needs
 * the SDK's `ScreenShield` installed by the host before the Activity is created
 * (`ScreenShieldHost.install(application, arrayOf(MainActivity::class.java.name), "marked")`); a layer attaches too late for
 * it. `screen_shared` needs nothing.
 */
class ScreenMarks(
    private val platform: Platform = AndroidPlatform,
) {
    /** The calls on the Activity, kept apart so that the decisions are tested on the JVM. */
    interface Platform {
        fun secure(activity: Activity, on: Boolean)
        fun tap(activity: Activity, onTouch: (MotionEvent) -> Unit): Any?
        fun untap(activity: Activity, handle: Any)
        fun enableBehavior(activity: Activity)
        fun forward(event: MotionEvent)
    }

    private val marked = LinkedHashMap<String, Boolean>() // id -> secure
    private var activity: Activity? = null
    private var tapHandle: Any? = null
    private var secured = false

    @Synchronized fun attach(activity: Activity) {
        detach()
        this.activity = activity
        apply()
    }

    @Synchronized fun detach() {
        val a = activity ?: return
        tapHandle?.let { runCatching { platform.untap(a, it) } }
        tapHandle = null
        if (secured) runCatching { platform.secure(a, false) }
        secured = false
        activity = null
    }

    /** Refuses an id that is not `[a-z_]{1,32}` (the only shape that may reach a log). */
    @Synchronized fun mark(id: String, secure: Boolean) {
        require(SCREEN_ID.matches(id)) { "screen id must be [a-z_]{1,32}" }
        marked[id] = secure
        apply()
    }

    @Synchronized fun unmark(id: String) {
        marked.remove(id)
        apply()
    }

    @Synchronized fun markedIds(): Set<String> = marked.keys.toSet()

    private fun apply() {
        val a = activity ?: return
        if (marked.isNotEmpty() && tapHandle == null) {
            platform.enableBehavior(a)
            tapHandle = runCatching { platform.tap(a) { ev -> if (isMarked()) platform.forward(ev) } }.getOrNull()
        }
        val wantSecure = marked.values.any { it }
        if (wantSecure != secured) {
            runCatching { platform.secure(a, wantSecure) }
            secured = wantSecure
        }
    }

    @Synchronized private fun isMarked(): Boolean = marked.isNotEmpty()

    internal object AndroidPlatform : Platform {
        override fun secure(activity: Activity, on: Boolean) {
            activity.runOnUiThread {
                val w = activity.window ?: return@runOnUiThread
                if (on) w.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) activity.setRecentsScreenshotEnabled(!on)
            }
        }

        override fun tap(activity: Activity, onTouch: (MotionEvent) -> Unit): Any? {
            val w = activity.window ?: return null
            val tap = TouchTap(w.callback, onTouch)
            w.callback = tap
            return tap
        }

        override fun untap(activity: Activity, handle: Any) {
            val w = activity.window ?: return
            // Only when ours is still the outermost: another library that wrapped after us keeps its chain (ours then
            // forwards nothing, because no screen is marked once the plugin detaches).
            if (w.callback === handle) w.callback = (handle as TouchTap).base
            else (handle as TouchTap).off = true
        }

        override fun enableBehavior(activity: Activity) {
            if (!BehaviorMonitor.shared.enabled) {
                BehaviorMonitor.shared.enable(BehaviorMonitor.accessibilityProbe(activity.applicationContext))
            }
        }

        override fun forward(event: MotionEvent) {
            ObscuredTouchMonitor.shared.onTouch(event)
            BehaviorMonitor.shared.onTouch(event)
        }
    }

    /** Delegates every call to the Activity's own callback; only reads the touch before passing it on. */
    internal class TouchTap(val base: Window.Callback, private val onTouch: (MotionEvent) -> Unit) : Window.Callback by base {
        @Volatile var off = false

        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            if (!off) runCatching { onTouch(event) }
            return base.dispatchTouchEvent(event)
        }
    }

    companion object {
        val SCREEN_ID = Regex("^[a-z_]{1,32}$")

        /** The marks every hybrid bridge of the process reads and its layer attaches the Activity to. */
        val shared = ScreenMarks()

        /**
         * Plan 44: `markScreen` (`screen`, `secure`: absent = true), `unmarkScreen` (`screen`) and `updateMalwareList` (`json`,
         * `publicKey`: X.509 SubjectPublicKeyInfo, bytes or, from a text channel, canonical Base64). Null = not one of these
         * methods. A refused id or list is a failure with a fixed message (the app's configuration), never a signal state.
         * The same rules as the Flutter plugin's `screenCall`; the bridges and the KMP client call it.
         */
        fun screenCall(
            screens: ScreenMarks,
            method: String,
            arg: (String) -> Any?,
            store: MalwareListStore = MalwareListStore.shared,
        ): kotlin.Result<Any?>? = when (method) {
            "markScreen" -> runCatching {
                val id = arg("screen") as? String
                if (id == null || !ScreenMarks.SCREEN_ID.matches(id)) throw IllegalArgumentException("Invalid screen id")
                screens.mark(id, arg("secure") as? Boolean ?: true)
                null
            }
            "unmarkScreen" -> runCatching {
                (arg("screen") as? String)?.let { screens.unmark(it) }
                null
            }
            "updateMalwareList" -> runCatching {
                val json = arg("json") as? String
                val key = when (val raw = arg("publicKey")) {
                    is ByteArray -> raw
                    is String -> canonicalBase64(raw)
                    else -> null
                }
                if (json == null || key == null) throw IllegalArgumentException("Invalid malware list call")
                try {
                    store.update(json, key)
                } catch (_: Exception) {
                    // invalid, unsigned or older than the held one: the held list stays (no rollback)
                    throw IllegalArgumentException("Malware list refused")
                }
                null
            }
            else -> null
        }

        /** The bytes of canonical RFC 4648 Base64 (the one text a writer produces for them), or null. */
        private fun canonicalBase64(text: String): ByteArray? = try {
            java.util.Base64.getDecoder().decode(text).takeIf { java.util.Base64.getEncoder().encodeToString(it) == text }
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
