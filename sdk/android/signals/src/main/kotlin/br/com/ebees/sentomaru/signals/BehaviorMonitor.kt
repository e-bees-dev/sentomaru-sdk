package br.com.ebees.sentomaru.signals

import android.content.Context
import android.os.Build
import android.view.MotionEvent
import android.view.accessibility.AccessibilityManager
import kotlin.math.ceil
import kotlin.math.sqrt

/**
 * What [BehaviorMonitor.snapshot] gives the app: the aggregates of the Fraud request member `behaviorSignals`
 * (Fraud API contract, `BehaviorIntelSignals`). Computed on the device; no touch, time stamp or coordinate is in it.
 * Members this slice does not collect are left out of [toJson] (the server reads a missing member as "no score").
 */
class BehaviorAggregate(
    val sampleCount: Int,
    val windowSeconds: Int,
    val interTapMeanMs: Double,
    val interTapStdDevMs: Double,
    val touchPressureVariance: Double,
) {
    /** `{"sampleCount":..,"windowSeconds":..,"interTapMeanMs":..,"interTapStdDevMs":..,"touchPressureVariance":..}` for the app's backend. */
    fun toJson(): String = "{\"sampleCount\":$sampleCount,\"windowSeconds\":$windowSeconds,\"interTapMeanMs\":${num(interTapMeanMs, 1)}," +
        "\"interTapStdDevMs\":${num(interTapStdDevMs, 1)},\"touchPressureVariance\":${num(touchPressureVariance, 4)}}"

    private fun num(v: Double, decimals: Int): String = java.math.BigDecimal(v).setScale(decimals, java.math.RoundingMode.HALF_EVEN)
        .stripTrailingZeros().toPlainString()
}

/**
 * F-04e, second slice (decision D-C4 of 21/11/2026: collect injection and accessibility): [BehaviorMonitor.report] =
 * the cadence [aggregate] (null under [BehaviorMonitor.MIN_SAMPLES] intervals) plus two flags that are `true` only when seen.
 * A flag that is not set is **left out** of [toJson], never sent as `false`: not seeing a mark is not proof of a clean device.
 * **False-positive risk, read before enabling:** assistive technology (screen readers, switch access) sends gestures as
 * accessibility events and produces the same marks as an injecting program, and `BEH_INJECTED_INPUT` weighs 30 by default.
 * The SDK cannot tell them apart. Start the server in observe/shadow and never deny on these flags alone.
 */
class BehaviorReport(
    val aggregate: BehaviorAggregate?,
    val injectedInputDetected: Boolean,
    val accessibilityAutomationActive: Boolean,
) {
    /** The members of `behaviorSignals` present in this report, for the app's backend; `{}` is never returned (see [BehaviorMonitor.report]). */
    fun toJson(): String {
        val parts = ArrayList<String>(7)
        aggregate?.toJson()?.removePrefix("{")?.removeSuffix("}")?.let { parts.add(it) }
        if (injectedInputDetected) parts.add("\"injectedInputDetected\":true")
        if (accessibilityAutomationActive) parts.add("\"accessibilityAutomationActive\":true")
        return "{" + parts.joinToString(",") + "}"
    }
}

/**
 * F-04e, first slice (D-PR1 released by the owner on 17/11/2026): cadence and pressure
 * aggregates of the touches on the screens the app marks, OFF by default and observe-only.
 *
 * - **Opt-in:** [enabled] is false until the app calls [enable]. While off, [onTouch] returns at once and nothing is kept.
 * - **Marked screens only:** like [ObscuredTouchMonitor], the app calls [onTouch] from the `dispatchTouchEvent` of each screen
 *   it marks (login, payment), never from a global `Window.Callback`.
 * - **What is kept, in memory only:** for each `ACTION_DOWN` the time gap to the previous one and its pressure, in two
 *   fixed-size rings ([MAX_SAMPLES]); no coordinate, no event, no text, no id. Nothing is written to disk, log or metric, and
 *   the SDK itself sends nothing: [snapshot] hands the aggregates to the app, which decides whether its backend forwards them.
 * - **Window:** the samples of the last [WINDOW_MS] at most; a gap above [GAP_RESET_MS] starts a new window (a pause is not cadence).
 * - **Small samples:** fewer than [MIN_SAMPLES] intervals give null, never a statistic (the server ignores < 10 too).
 * - **Injection and accessibility (second slice):** [report] also says, as `true`-only booleans, whether a touch of the window
 *   carried an injection mark (accessibility-event flag, API 33, or a virtual input device id) and whether an enabled
 *   accessibility service that is not an accessibility tool was found ([accessibilityProbe], API 34+; below it the probe
 *   answers nothing). Assistive technology gives the same marks: see [BehaviorReport]. Nothing here blocks anything.
 */
class BehaviorMonitor(enabled: Boolean = false) {
    private val lock = Any()
    @Volatile var enabled: Boolean = enabled
        private set
    private val gaps = DoubleArray(MAX_SAMPLES)
    private val pressures = DoubleArray(MAX_SAMPLES)
    private var count = 0
    private var next = 0
    private var lastDownMs = -1L
    private var windowStartMs = -1L
    private var injectedSeen = false
    @Volatile private var probe: (() -> Boolean?)? = null

    /** Turns the collection on. Called by the app, from its own configuration. */
    fun enable() { enabled = true }

    /** [enable], and the accessibility-automation flag is read from [accessibilityProbe] (see [accessibilityProbe]); null = not collected. */
    fun enable(accessibilityProbe: (() -> Boolean?)?) { probe = accessibilityProbe; enabled = true }

    /** Turns it off and forgets everything held. */
    fun disable() { synchronized(lock) { enabled = false; probe = null; injectedSeen = false; clear() } }

    /** Thin wrapper over [record]; never throws. */
    fun onTouch(event: MotionEvent) {
        if (!enabled) return
        try {
            record(event.actionMasked == MotionEvent.ACTION_DOWN, event.eventTime, event.pressure.toDouble(),
                (event.flags and ACCESSIBILITY_EVENT) != 0 || event.deviceId < 0)
        } catch (_: Exception) {
            // a broken event costs only this touch
        }
    }

    internal fun record(isDown: Boolean, eventTimeMs: Long, pressure: Double, injected: Boolean = false) {
        if (!enabled || !isDown) return
        synchronized(lock) {
            if (injected) injectedSeen = true // survives a window reset: kept until report() or disable()
            if (lastDownMs >= 0 && (eventTimeMs < lastDownMs || eventTimeMs - lastDownMs > GAP_RESET_MS)) clear()
            if (lastDownMs >= 0 && eventTimeMs - windowStartMs > WINDOW_MS) clear()
            if (lastDownMs >= 0) {
                gaps[next] = (eventTimeMs - lastDownMs).toDouble()
                pressures[next] = if (pressure.isFinite()) pressure else 0.0
                next = (next + 1) % MAX_SAMPLES
                if (count < MAX_SAMPLES) count++
            } else {
                windowStartMs = eventTimeMs
            }
            lastDownMs = eventTimeMs
        }
    }

    /** The aggregates of the window that ends now, then forgets it; null while disabled or under [MIN_SAMPLES] intervals. */
    fun snapshot(): BehaviorAggregate? = synchronized(lock) {
        if (!enabled || count < MIN_SAMPLES) return@synchronized null
        val n = count
        val g = gaps.copyOf(n); val p = pressures.copyOf(n)
        val windowMs = lastDownMs - windowStartMs
        clear()
        val mean = g.average()
        BehaviorAggregate(n, ceil(windowMs / 1000.0).toInt().coerceIn(1, WINDOW_MS.toInt() / 1000), mean, stdDev(g, mean), variance(p))
    }

    /**
     * The aggregates and flags of the window that ends now, then forgets them. Null while disabled, or when there is nothing
     * to say (under [MIN_SAMPLES] intervals and no flag): an empty report is never produced. The accessibility probe runs
     * here, off the touch path, and a probe that throws or answers null costs only that flag.
     */
    fun report(): BehaviorReport? {
        if (!enabled) return null
        val aggregate = snapshot()
        val injected = synchronized(lock) { injectedSeen.also { injectedSeen = false } }
        val accessibility = try { probe?.invoke() == true } catch (_: Exception) { false }
        if (aggregate == null && !injected && !accessibility) return null
        return BehaviorReport(aggregate, injected, accessibility)
    }

    private fun clear() { count = 0; next = 0; lastDownMs = -1L; windowStartMs = -1L; gaps.fill(0.0); pressures.fill(0.0) }

    private fun variance(v: DoubleArray): Double { val m = v.average(); return v.sumOf { (it - m) * (it - m) } / v.size }
    private fun stdDev(v: DoubleArray, mean: Double): Double = sqrt(v.sumOf { (it - mean) * (it - mean) } / v.size)

    companion object {
        /** Off until the app enables it. */
        val shared = BehaviorMonitor()
        const val MAX_SAMPLES = 64
        /** The server scores only with 10 or more samples (`MinBehaviorSamples`). */
        const val MIN_SAMPLES = 10
        const val WINDOW_MS = 300_000L
        const val GAP_RESET_MS = 30_000L
        // MotionEvent.FLAG_IS_ACCESSIBILITY_EVENT (0x800, API 33); a negative device id is a virtual input device (as ObscuredTouchMonitor).
        private const val ACCESSIBILITY_EVENT = 0x800

        /**
         * Probe for [enable]: true when an enabled accessibility service is **not** marked as an accessibility tool
         * (`AccessibilityServiceInfo.isAccessibilityTool`, API 34). Screen readers declare themselves tools, so they are not
         * counted; a service that does not declare it is (the usual shape of an automation trojan), and so can be a
         * legitimate non-tool service (a false positive). Below API 34 the tool mark does not exist: the answer is null
         * (not collected), never `false`. The SDK adds no permission; the call needs none.
         */
        @JvmStatic fun accessibilityProbe(context: Context): () -> Boolean? = {
            if (Build.VERSION.SDK_INT < 34) null
            else {
                val manager = context.applicationContext.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                manager?.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                    ?.any { !it.isAccessibilityTool }
            }
        }
    }
}
