package br.com.ebees.sentomaru.signals

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** F-04e first slice: off by default, aggregates only, nothing kept outside memory, no statistic from a small sample. */
class BehaviorMonitorTest {
    private fun fed(m: BehaviorMonitor, taps: Int, gapMs: Long = 250, pressure: (Int) -> Double = { 0.4 }, start: Long = 1000) {
        for (i in 0..taps) m.record(true, start + i * gapMs, pressure(i))
    }

    @Test fun offByDefaultKeepsAndGivesNothing() {
        val m = BehaviorMonitor()
        assertFalse(m.enabled)
        fed(m, 30)
        assertNull(m.snapshot())
        m.enable()
        assertNull("nothing from the time it was off", m.snapshot())
    }

    @Test fun sharedInstanceIsOff() { assertFalse(BehaviorMonitor.shared.enabled) }

    @Test fun roboticCadenceGivesZeroStdDevAndZeroPressureVariance() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, 12)
        val a = m.snapshot()!!
        assertEquals(12, a.sampleCount)
        assertEquals(250.0, a.interTapMeanMs, 0.0001)
        assertEquals(0.0, a.interTapStdDevMs, 0.0001)
        assertEquals(0.0, a.touchPressureVariance, 0.0001)
        assertEquals(3, a.windowSeconds)
    }

    @Test fun humanLikeJitterGivesPositiveStatistics() {
        val m = BehaviorMonitor().apply { enable() }
        var t = 0L
        for ((i, gap) in listOf(0L, 180, 420, 260, 610, 300, 150, 520, 280, 390, 230, 480).withIndex()) { t += gap; m.record(true, t, 0.3 + (i % 5) * 0.07) }
        val a = m.snapshot()!!
        assertTrue(a.interTapStdDevMs > 15.0)
        assertTrue(a.touchPressureVariance > 0.0)
    }

    @Test fun underTenIntervalsGivesNullNotAStatistic() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, BehaviorMonitor.MIN_SAMPLES - 1)
        assertNull(m.snapshot())
        m.record(true, 1000L + 10 * 250, 0.4) // the tenth interval
        assertNotNull(m.snapshot())
    }

    @Test fun snapshotForgetsTheWindow() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, 12)
        assertNotNull(m.snapshot())
        assertNull(m.snapshot())
    }

    @Test fun aLongPauseStartsANewWindow() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, 8)
        m.record(true, 1000L + 8 * 250 + BehaviorMonitor.GAP_RESET_MS + 1, 0.4)
        assertNull("the 8 earlier gaps were dropped", m.snapshot())
    }

    @Test fun onlyDownEventsCountAndTimeGoingBackwardsResets() {
        val m = BehaviorMonitor().apply { enable() }
        for (i in 0..12) { m.record(true, 1000L + i * 250, 0.4); m.record(false, 1100L + i * 250, 0.4) }
        assertEquals(12, m.snapshot()!!.sampleCount)
        fed(m, 6); m.record(true, 5, 0.4)
        assertNull(m.snapshot())
    }

    @Test fun ringIsBoundedAndNonFinitePressureIsHarmless() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, 500, pressure = { if (it == 3) Double.NaN else 0.5 })
        val a = m.snapshot()!!
        assertEquals(BehaviorMonitor.MAX_SAMPLES, a.sampleCount)
        assertTrue(a.touchPressureVariance.isFinite())
    }

    @Test fun disableForgetsAndStopsTheCollection() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, 12)
        m.disable()
        m.enable()
        assertNull(m.snapshot())
    }

    @Test fun jsonHasOnlyAggregatesNoTimeNoRawValue() {
        val m = BehaviorMonitor().apply { enable() }
        fed(m, 12, start = 987654321)
        val json = m.snapshot()!!.toJson()
        assertEquals("{\"sampleCount\":12,\"windowSeconds\":3,\"interTapMeanMs\":250,\"interTapStdDevMs\":0,\"touchPressureVariance\":0}", json)
        assertFalse(json.contains("987654321"))
        assertFalse(json.contains("injected", ignoreCase = true))
    }

    /** The shared vector (contracts/sdk/behavior-aggregate-vectors-v1.json): the iOS and Flutter monitors read the same cases. */
    @Test fun sharedVectorsGiveTheSameAggregates() {
        val text = java.io.File(System.getProperty("sentomaru.behaviorVectors")!!).readText()
        val lines = text.lines().filter { it.trimStart().startsWith("{\"name\"") }
        assertTrue(lines.size >= 9)
        val touch = Regex("\\{\"tMs\":(\\d+),\"pressure\":(null|[-0-9.eE]+)\\}")
        val num = { l: String, k: String -> Regex("\"$k\":([-0-9.eE]+|null)").find(l.substringAfter("\"expected\":"))!!.groupValues[1] }
        var ran = 0
        for (line in lines) {
            val touches = touch.findAll(line.substringBefore("\"expected\":")).map { it.groupValues[1].toLong() to it.groupValues[2] }.toList()
            if (touches.any { it.second == "null" }) continue // Android always has a pressure
            val m = BehaviorMonitor().apply { enable() }
            touches.forEach { m.record(true, it.first, it.second.toDouble()) }
            val name = Regex("\"name\":\"([^\"]+)\"").find(line)!!.groupValues[1]
            val got = m.snapshot()
            if (line.substringAfter("\"expected\":").startsWith("null")) { assertNull(name, got); ran++; continue }
            assertNotNull(name, got)
            assertEquals(name, num(line, "sampleCount").toInt(), got!!.sampleCount)
            assertEquals(name, num(line, "windowSeconds").toInt(), got.windowSeconds)
            for ((k, v) in listOf("interTapMeanMs" to got.interTapMeanMs, "interTapStdDevMs" to got.interTapStdDevMs, "touchPressureVariance" to got.touchPressureVariance)) {
                val want = num(line, k).toDouble()
                assertEquals("$name $k", want, v, maxOf(1e-9, Math.abs(want) * 1e-6))
            }
            ran++
        }
        assertTrue(ran >= 8)
    }

    // ---- second slice: injection and accessibility (decision D-C4, 21/11/2026) ----

    @Test fun reportIsNullWhileOffAndWhenThereIsNothingToSay() {
        val off = BehaviorMonitor()
        off.record(true, 1000, 0.4, injected = true)
        assertNull(off.report())
        val on = BehaviorMonitor().apply { enable() }
        fed(on, 3)
        assertNull("under 10 intervals and no flag", on.report())
    }

    @Test fun injectionIsReportedEvenUnderTenIntervalsAndOnlyAsTrue() {
        val m = BehaviorMonitor().apply { enable() }
        m.record(true, 1000, 0.4, injected = true); m.record(true, 1200, 0.4)
        val r = m.report()!!
        assertTrue(r.injectedInputDetected); assertNull(r.aggregate)
        assertEquals("{\"injectedInputDetected\":true}", r.toJson())
        assertNull("the flag is forgotten by the report", m.report())
    }

    @Test fun injectionSurvivesAWindowResetUntilReported() {
        val m = BehaviorMonitor().apply { enable() }
        m.record(true, 1000, 0.4, injected = true)
        m.record(true, 1000 + BehaviorMonitor.GAP_RESET_MS + 1, 0.4)
        assertTrue(m.report()!!.injectedInputDetected)
    }

    @Test fun reportCarriesTheAggregateAndFlagsTogether() {
        val m = BehaviorMonitor().apply { enable { true } }
        fed(m, 12); m.record(true, 5000, 0.4, injected = true)
        val json = m.report()!!.toJson()
        assertTrue(json.startsWith("{\"sampleCount\":13,"))
        assertTrue(json.endsWith(",\"injectedInputDetected\":true,\"accessibilityAutomationActive\":true}"))
    }

    @Test fun accessibilityProbeFalseNullOrThrowingNeverBecomesAFlag() {
        for (probe in listOf<() -> Boolean?>({ false }, { null }, { throw IllegalStateException("x") })) {
            val m = BehaviorMonitor().apply { enable(probe) }
            assertNull(m.report())
        }
        val m = BehaviorMonitor().apply { enable { true } }
        assertEquals("{\"accessibilityAutomationActive\":true}", m.report()!!.toJson())
    }

    @Test fun noFlagIsEverSentAsFalse() {
        val m = BehaviorMonitor().apply { enable { false } }
        fed(m, 12)
        val json = m.report()!!.toJson()
        assertFalse(json.contains("false")); assertFalse(json.contains("injected")); assertFalse(json.contains("accessibility"))
    }

    @Test fun disableForgetsTheFlagsAndTheProbe() {
        val m = BehaviorMonitor().apply { enable { true } }
        m.record(true, 1000, 0.4, injected = true)
        m.disable(); m.enable()
        assertNull(m.report())
    }

    @Test fun theLibraryDeclaresNoPermissionAndNoNetworkUse() {
        val src = java.io.File(System.getProperty("user.dir"), "src/main/kotlin/br/com/ebees/sentomaru/signals/BehaviorMonitor.kt").readText()
        for (forbidden in listOf("java.io.File", "SharedPreferences", "android.util.Log", "HttpURLConnection", "okhttp3", "openFileOutput"))
            assertFalse(forbidden, src.contains("import $forbidden") || src.contains("$forbidden("))
    }

    // ---- F3-7 (plano 44): human touch absent during an operation (design docs/design/humantouch-pix-w246/) ----

    private class Clock(var now: Long = 0)

    private fun monitor(clock: Clock, enabled: Boolean = true) = BehaviorMonitor.withClock(enabled = false, clock = { clock.now }).also { if (enabled) it.enable() }

    /** The shared vector (contracts/sdk/human-touch-vectors-v1.json): one monitor per case, one expectation per report(). */
    @Test fun humanTouchVectorsGiveTheSameReports() {
        val text = java.io.File(System.getProperty("sentomaru.humanTouchVectors")!!).readText()
        val lines = text.lines().filter { it.trimStart().startsWith("{\"name\"") }
        assertEquals(14, lines.size)
        val step = Regex("\\{\"op\":\"(\\w+)\"(?:,\"kind\":\"(\\w+)\")?(?:,\"tMs\":(\\d+))?\\}")
        for (line in lines) {
            val name = Regex("\"name\":\"([^\"]+)\"").find(line)!!.groupValues[1]
            val clock = Clock()
            val m = monitor(clock, enabled = line.contains("\"enabled\":true"))
            val got = ArrayList<String>()
            for (s in step.findAll(line.substringAfter("\"steps\":").substringBefore("\"expected\":"))) {
                val (op, kind, t) = s.destructured
                val ms = t.ifEmpty { "0" }.toLong()
                when (op) {
                    "begin" -> { clock.now = ms; m.beginOperation() }
                    "down", "move" -> m.record(op == "down", ms, 0.4, injected = kind != "human")
                    "report" -> { clock.now = ms; val r = m.report(); got.add(if (r == null) "null" else if (r.humanTouchAbsent) "true" else "absent") }
                    "disable" -> m.disable()
                    "enable" -> m.enable()
                    else -> throw AssertionError("$name: unknown step $op")
                }
            }
            val want = Regex("null|\\{\"humanTouchAbsent\":true\\}|\\{\\}").findAll(line.substringAfter("\"expected\":"))
                .map { when (it.value) { "null" -> "null"; "{}" -> "absent"; else -> "true" } }.toList()
            assertEquals(name, want.size, got.size)
            // {} = the member is left out (a null report leaves it out too); null = report() itself must be null; true = present.
            for ((w, g) in want.zip(got)) {
                if (w == "null") assertEquals(name, "null", g) else assertEquals(name, w == "true", g == "true")
            }
        }
    }

    @Test fun humanTouchAbsentIsSentOnlyAsTrueAndLast() {
        val clock = Clock()
        val m = monitor(clock)
        m.beginOperation(); m.record(true, 100, 0.4, injected = true)
        clock.now = 1000
        val r = m.report()!!
        assertTrue(r.humanTouchAbsent)
        assertEquals("{\"injectedInputDetected\":true,\"humanTouchAbsent\":true}", r.toJson())
        val human = monitor(clock)
        human.beginOperation(); human.record(true, 100, 0.4, injected = true); human.record(true, 200, 0.4)
        val json = human.report()!!.toJson()
        assertFalse(json.contains("humanTouchAbsent")); assertFalse(json.contains("false"))
    }

    @Test fun beginOperationWhileOffKeepsNothing() {
        val clock = Clock()
        val m = monitor(clock, enabled = false)
        m.beginOperation(); m.enable(); m.record(true, 100, 0.4, injected = true)
        clock.now = 1000
        assertFalse("the begin happened while off", m.report()!!.humanTouchAbsent)
    }

    @Test fun aClockGoingBackwardsIsNotAFreshOperation() {
        val clock = Clock(5000)
        val m = monitor(clock)
        m.beginOperation(); m.record(true, 100, 0.4, injected = true)
        clock.now = 4000
        assertFalse(m.report()!!.humanTouchAbsent)
    }

    @Test fun theThreeParameterConstructorStillExistsAndDefaultsToNoClaim() {
        val r = BehaviorReport(null, true, false)
        assertFalse(r.humanTouchAbsent)
        assertEquals("{\"injectedInputDetected\":true}", r.toJson())
        val ctor = BehaviorReport::class.java.constructors.map { it.parameterTypes.size }.toSet()
        assertTrue("binary compatibility: the 3-argument constructor", 3 in ctor)
    }

    @Test fun beginOperationIsOffTheSharedPathByDefault() {
        // the shared monitor is off: beginOperation on it keeps nothing and report() stays null
        BehaviorMonitor.shared.beginOperation()
        assertNull(BehaviorMonitor.shared.report())
    }

    @Test fun aDisableDuringBeginOperationLeavesNoOperation() {
        // the clock runs inside beginOperation(): a disable() there is a disable() between the check and the write
        var m: BehaviorMonitor? = null
        var calls = 0
        m = BehaviorMonitor.withClock(enabled = false, clock = { if (calls++ == 0) m!!.disable(); 0L })
        m.enable()
        m.beginOperation()
        m.enable(); m.record(true, 100, 0.4, injected = true)
        assertFalse("the operation must not survive the disable", m.report()!!.humanTouchAbsent)
    }

    @Test fun thePublicConstructorsAreTheOldOnesAndTheClockIsNotPublic() {
        // synthetic constructors (Kotlin's DefaultConstructorMarker bridges) cannot be called from Java source
        val public = BehaviorMonitor::class.java.constructors.filter { !it.isSynthetic }.map { it.parameterTypes.toList() }.toSet()
        assertEquals(setOf(emptyList<Class<*>>(), listOf(java.lang.Boolean.TYPE)), public)
        assertNotNull(BehaviorMonitor::class.java.getConstructor())
        assertNotNull(BehaviorMonitor::class.java.getConstructor(java.lang.Boolean.TYPE))
    }
}
