package br.com.ebees.sentomaru.lab.tecnicas.a11y

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.graphics.Rect
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

/**
 * Technique T1/T4 of plan 44, benign: scoped by its configuration to the two lab targets only, the Loja Aurora lab app
 * (sentomaru-lab-ecommerce, a Flutter app with a single Activity, so route changes arrive as content changes too) and, for the
 * A01 and A03 cases of F4-1 (w249), the perf lab app showing the SDK's confirmation screen, whose button is `Confirmar` (exact
 * label: no other button of either app is touched).
 * On every target window or content change (at most one read every 1.5 s) it counts the nodes it can read and how many
 * carry text (counts only, never the text). When the payment button (`Confirmar compra` / `Tentar novamente`, the screen
 * the app marks) is in the tree it (1) clicks it with ACTION_CLICK and (2) one second later taps the same spot with a
 * dispatched gesture, the injected touch the SDK looks for. It acts at most [MAX_ACTS] times per connection, so it never
 * loops on the payment. There is no blind tap: a button it cannot read is logged as `found=false` and nothing is touched.
 * Lines: `SentomaruLabA11y connected=true`; per read that changed, `nodes=<n> text_nodes=<n> found=false`; per action,
 * `nodes=<n> text_nodes=<n> found=true click=<ok|fail> gesture=<ok|cancelled|fail> tap=button`.
 * w249 H (F4-1): on the perf lab app every read is an attempt and is logged, also when the service has no window to read
 * (`attempt=<n> window=none`, or `window=other` when the active window is another app's), and it reads again every
 * [POLL_MS] for [POLLS] reads after connecting (the SDK screen is marked accessibility-data-sensitive on API 34+, so its events
 * may never reach a non-tool service). Each perf line carries `attempt=<n> window=target`. The harness decides from the perf lab
 * app's own lines whether the SDK screen was on top at that moment: a read of the empty lab activity behind it never counts.
 */
class LabA11yService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private var lastRead = 0L
    private var lastLogged = ""
    private var acts = 0
    private var attempts = 0

    override fun onServiceConnected() {
        super.onServiceConnected()
        handler.removeCallbacksAndMessages(null) // a reconnect starts its own reads; none of an older connection survives
        acts = 0
        attempts = 0
        Log.i(TAG, "connected=true")
        handler.postDelayed({ read() }, 1_000)
        for (i in 1..POLLS) handler.postDelayed({ poll() }, 1_000 + i * POLL_MS)
    }

    /** One timed read for the perf lab app: logged even when there is no window to read. */
    private fun poll() {
        val root = rootInActiveWindow
        val pkg = root?.packageName?.toString()
        if (pkg == null || pkg !in TARGETS) {
            attempts++
            Log.i(TAG, "attempt=$attempts window=${if (root == null) "none" else "other"}")
            return
        }
        if (pkg == PERF) read()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        if (event.packageName?.toString() !in TARGETS) return
        val now = System.currentTimeMillis()
        if (now - lastRead < 1_500) return
        lastRead = now
        handler.postDelayed({ read() }, 800)
    }

    private fun read() {
        val root = rootInActiveWindow ?: return
        val labels = TARGETS[root.packageName?.toString()] ?: return
        var nodes = 0
        var textNodes = 0
        var button: AccessibilityNodeInfo? = null
        fun walk(n: AccessibilityNodeInfo?, depth: Int) {
            if (n == null || depth > 48) return
            nodes++
            if (!n.text.isNullOrEmpty()) textNodes++
            if (button == null && n.isClickable && labels.any { it.matches(label(n).trim()) }) button = n
            for (i in 0 until n.childCount) walk(n.getChild(i), depth + 1)
        }
        walk(root, 0)
        val target = button
        val perf = root.packageName?.toString() == PERF
        val prefix = if (perf) "attempt=${++attempts} window=target " else ""
        if (target == null || acts >= MAX_ACTS) {
            val line = "nodes=$nodes text_nodes=$textNodes found=${target != null}"
            if (perf) Log.i(TAG, prefix + line) else if (line != lastLogged) Log.i(TAG, line)
            lastLogged = line
            return
        }
        acts++
        val r = Rect()
        target.getBoundsInScreen(r)
        if (perf) {
            // w249 H (second review): on the perf lab app the find is logged BEFORE the click, so the line lands while the screen
            // it was read on is still in front (the click can end that screen; the gesture line comes 1 s later, after it).
            Log.i(TAG, "${prefix}nodes=$nodes text_nodes=$textNodes found=true act=click")
            val click = if (target.performAction(AccessibilityNodeInfo.ACTION_CLICK)) "ok" else "fail"
            handler.postDelayed({ tap(r, nodes, textNodes, click, prefix) }, 1_000)
        } else {
            // #942: on the Loja Aurora, dispatch the injected gesture FIRST while the button is still at `r`, so
            // BehaviorMonitor.onTouch() records `injectedInputDetected` before any payment attempt triggers collect().
            // ACTION_CLICK runs 1 s later only as fallback in case the gesture did not trigger the click.
            tapThenClick(target, r, nodes, textNodes, prefix)
        }
    }

    private fun label(n: AccessibilityNodeInfo): String = "${n.text ?: ""} ${n.contentDescription ?: ""}"

    private fun tapThenClick(target: AccessibilityNodeInfo, r: Rect, nodes: Int, textNodes: Int, prefix: String) {
        val path = Path().apply { moveTo(r.exactCenterX(), r.exactCenterY()) }
        val gesture = GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, 50)).build()
        fun finish(gestureResult: String) {
            handler.postDelayed({
                val click = if (target.performAction(AccessibilityNodeInfo.ACTION_CLICK)) "ok" else "fail"
                log(prefix, nodes, textNodes, click, gestureResult)
            }, 1_000)
        }
        val sent = dispatchGesture(gesture, object : GestureResultCallback() {
            override fun onCompleted(g: GestureDescription) = finish("ok")
            override fun onCancelled(g: GestureDescription) = finish("cancelled")
        }, null)
        if (!sent) finish("fail")
    }

    private fun tap(r: Rect, nodes: Int, textNodes: Int, click: String, prefix: String) {
        val path = Path().apply { moveTo(r.exactCenterX(), r.exactCenterY()) }
        val gesture = GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, 50)).build()
        val sent = dispatchGesture(gesture, object : GestureResultCallback() {
            override fun onCompleted(g: GestureDescription) = log(prefix, nodes, textNodes, click, "ok")
            override fun onCancelled(g: GestureDescription) = log(prefix, nodes, textNodes, click, "cancelled")
        }, null)
        if (!sent) log(prefix, nodes, textNodes, click, "fail")
    }

    private fun log(prefix: String, nodes: Int, textNodes: Int, click: String, gesture: String) {
        Log.i(TAG, "${prefix}nodes=$nodes text_nodes=$textNodes found=true click=$click gesture=$gesture tap=button")
    }

    override fun onInterrupt() {}

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null) // disabled: no read (and no `window=none` line) after the service is gone
        super.onDestroy()
    }

    companion object {
        const val TAG = "SentomaruLabA11y"
        const val MAX_ACTS = 2
        const val PERF = "br.com.ebees.sentomaru.perf"
        const val POLL_MS = 2_000L
        const val POLLS = 40
        /** Lab target package to the labels of the button the service acts on: a substring for the Loja Aurora (as before),
         *  the exact default label of the SDK's confirmation screen for the perf lab app. */
        val TARGETS = mapOf(
            "br.com.ebees.sentomaru.sentomaru_flutter_sample" to listOf("Confirmar compra", "Tentar novamente")
                .map { Regex(".*" + Regex.escape(it) + ".*", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)) },
            PERF to listOf(Regex("Confirmar", RegexOption.IGNORE_CASE)),
        )
    }
}
