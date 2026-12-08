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
 * Technique T1/T4 of plan 44, benign: scoped by its configuration to the lab target only, the Loja Aurora lab app
 * (sentomaru-lab-ecommerce, a Flutter app with a single Activity, so route changes arrive as content changes too).
 * On every target window or content change (at most one read every 1.5 s) it counts the nodes it can read and how many
 * carry text (counts only, never the text). When the payment button (`Confirmar compra` / `Tentar novamente`, the screen
 * the app marks) is in the tree it (1) clicks it with ACTION_CLICK and (2) one second later taps the same spot with a
 * dispatched gesture, the injected touch the SDK looks for. It acts at most [MAX_ACTS] times per connection, so it never
 * loops on the payment. There is no blind tap: a button it cannot read is logged as `found=false` and nothing is touched.
 * Lines: `SentomaruLabA11y connected=true`; per read that changed, `nodes=<n> text_nodes=<n> found=false`; per action,
 * `nodes=<n> text_nodes=<n> found=true click=<ok|fail> gesture=<ok|cancelled|fail> tap=button`.
 */
class LabA11yService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private var lastRead = 0L
    private var lastLogged = ""
    private var acts = 0

    override fun onServiceConnected() {
        super.onServiceConnected()
        acts = 0
        Log.i(TAG, "connected=true")
        handler.postDelayed({ read() }, 1_000)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        if (event.packageName?.toString() != TARGET) return
        val now = System.currentTimeMillis()
        if (now - lastRead < 1_500) return
        lastRead = now
        handler.postDelayed({ read() }, 800)
    }

    private fun read() {
        val root = rootInActiveWindow ?: return
        if (root.packageName?.toString() != TARGET) return
        var nodes = 0
        var textNodes = 0
        var button: AccessibilityNodeInfo? = null
        fun walk(n: AccessibilityNodeInfo?, depth: Int) {
            if (n == null || depth > 48) return
            nodes++
            if (!n.text.isNullOrEmpty()) textNodes++
            if (button == null && n.isClickable && BUTTON.any { label(n).contains(it, ignoreCase = true) }) button = n
            for (i in 0 until n.childCount) walk(n.getChild(i), depth + 1)
        }
        walk(root, 0)
        val target = button
        if (target == null || acts >= MAX_ACTS) {
            val line = "nodes=$nodes text_nodes=$textNodes found=${target != null}"
            if (line != lastLogged) Log.i(TAG, line)
            lastLogged = line
            return
        }
        acts++
        val click = if (target.performAction(AccessibilityNodeInfo.ACTION_CLICK)) "ok" else "fail"
        val r = Rect()
        target.getBoundsInScreen(r)
        handler.postDelayed({ tap(r, nodes, textNodes, click) }, 1_000)
    }

    private fun label(n: AccessibilityNodeInfo): String = "${n.text ?: ""} ${n.contentDescription ?: ""}"

    private fun tap(r: Rect, nodes: Int, textNodes: Int, click: String) {
        val path = Path().apply { moveTo(r.exactCenterX(), r.exactCenterY()) }
        val gesture = GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, 50)).build()
        val sent = dispatchGesture(gesture, object : GestureResultCallback() {
            override fun onCompleted(g: GestureDescription) = log(nodes, textNodes, click, "ok")
            override fun onCancelled(g: GestureDescription) = log(nodes, textNodes, click, "cancelled")
        }, null)
        if (!sent) log(nodes, textNodes, click, "fail")
    }

    private fun log(nodes: Int, textNodes: Int, click: String, gesture: String) {
        Log.i(TAG, "nodes=$nodes text_nodes=$textNodes found=true click=$click gesture=$gesture tap=button")
    }

    override fun onInterrupt() {}

    companion object {
        const val TAG = "SentomaruLabA11y"
        const val TARGET = "br.com.ebees.sentomaru.sentomaru_flutter_sample"
        const val MAX_ACTS = 2
        val BUTTON = listOf("Confirmar compra", "Tentar novamente")
    }
}
