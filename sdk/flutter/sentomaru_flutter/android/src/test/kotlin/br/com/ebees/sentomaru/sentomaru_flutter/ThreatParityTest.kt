package br.com.ebees.sentomaru.sentomaru_flutter

import android.app.Activity
import android.view.MotionEvent
import br.com.ebees.sentomaru.hybrid.DeviceThreatOptions
import br.com.ebees.sentomaru.hybrid.ScreenMarks
import br.com.ebees.sentomaru.signals.BehaviorAggregate
import br.com.ebees.sentomaru.signals.BehaviorReport
import br.com.ebees.sentomaru.signals.MalwareListStore
import br.com.ebees.sentomaru.signals.SignalsCatalog
import br.com.ebees.sentomaru.signals.SignalsCollector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Plan 44 (Flutter parity, F1.3 option b): the device threat and screen opt-ins of `collectSignalsSnapshot`, and the screen
 * marks Dart sets. Without the new options the collectors are the ones of 1.0.0-rc.2.
 */
class ThreatParityTest {
    @Test fun deviceThreatAndScreenAddTheirIdsLastAndTheirBudgetOnlyWithRasp() {
        val only = SentomaruFlutterPlugin.signalsCollector(rasp = false, deviceThreat = DeviceThreatOptions(emptyList(), emptyList()),
            screen = true)
        assertEquals(SignalsCatalog.DEFAULT_CAPABILITY_IDS + SignalsCatalog.DEVICE_THREAT_CAPABILITY_IDS +
            SignalsCatalog.SCREEN_CAPABILITY_IDS, only.detectors.map { it.capabilityId })
        assertNull(only.deadlineMs) // the six frozen ones never get a deadline without rasp
        val all = SentomaruFlutterPlugin.signalsCollector(rasp = true, expectedSignerDigests = emptyList(), session = true,
            deviceThreat = DeviceThreatOptions(listOf("a.b"), emptyList()), screen = true)
        assertEquals(SignalsCatalog.DEFAULT_CAPABILITY_IDS + SignalsCatalog.RASP_CAPABILITY_IDS +
            SignalsCatalog.APP_INTEGRITY_CAPABILITY_IDS + SignalsCatalog.SESSION_CAPABILITY_IDS +
            SignalsCatalog.DEVICE_THREAT_CAPABILITY_IDS + SignalsCatalog.SCREEN_CAPABILITY_IDS, all.detectors.map { it.capabilityId })
        assertEquals(SignalsCollector.RASP_DEADLINE_MS + SignalsCollector.APP_INTEGRITY_BUDGET_MS + SignalsCollector.SESSION_BUDGET_MS +
            SignalsCollector.DEVICE_THREAT_BUDGET_MS + SignalsCollector.SCREEN_BUDGET_MS, all.deadlineMs)
    }

    @Test fun withoutTheNewOptionsNothingChanges() {
        val plain = SentomaruFlutterPlugin.signalsCollector(rasp = false)
        assertEquals(SignalsCatalog.DEFAULT_CAPABILITY_IDS, plain.detectors.map { it.capabilityId })
    }

    @Test fun virtualizedAddsTheContainerDetectorAndItsBudgetOnlyWithRasp() {
        val only = SentomaruFlutterPlugin.signalsCollector(rasp = false, virtualized = true)
        assertEquals(SignalsCatalog.DEFAULT_CAPABILITY_IDS + "app_virtualized", only.detectors.map { it.capabilityId })
        assertNull(only.deadlineMs)
        val rasp = SentomaruFlutterPlugin.signalsCollector(rasp = true, virtualized = true)
        assertEquals(SignalsCollector.RASP_DEADLINE_MS + SignalsCollector.VIRTUAL_BUDGET_MS, rasp.deadlineMs)
    }

    @Test fun aMarkThatCannotBeAnsweredIsAbsentNeverFalse() {
        val touches = BehaviorAggregate(10, 5, 500.0, 100.0, 0.0)
        assertEquals(mapOf("injectedInputDetected" to false, "accessibilityAutomationActive" to true),
            SentomaruFlutterPlugin.behaviorMarks(true, { BehaviorReport(touches, false, true) }, { true }))
        assertEquals(mapOf("injectedInputDetected" to true),
            SentomaruFlutterPlugin.behaviorMarks(true, { BehaviorReport(null, true, false) }, { null }))
        // Automation alone: no touch was observed, so nothing is said about injection.
        assertEquals(mapOf("accessibilityAutomationActive" to true),
            SentomaruFlutterPlugin.behaviorMarks(true, { BehaviorReport(null, false, true) }, { true }))
        assertEquals(emptyMap<String, Boolean>(), SentomaruFlutterPlugin.behaviorMarks(false, { BehaviorReport(touches, true, true) }, { null }))
        assertEquals(emptyMap<String, Boolean>(), SentomaruFlutterPlugin.behaviorMarks(true, { null }, { null })) // no report
        assertEquals(emptyMap<String, Boolean>(), SentomaruFlutterPlugin.behaviorMarks(true, { error("x") }, { error("y") }))
    }

    @Test fun theDeviceThreatMapIsReadStrictly() {
        assertNull(SentomaruFlutterPlugin.deviceThreatOptions(null))
        assertEquals(DeviceThreatOptions(emptyList(), emptyList()), SentomaruFlutterPlugin.deviceThreatOptions(emptyMap<String, Any>()))
        assertEquals(DeviceThreatOptions(listOf("x.y"), listOf("k.b")), SentomaruFlutterPlugin.deviceThreatOptions(
            mapOf("riskyAccessibilityPackages" to listOf("x.y"), "knownInputMethodPackages" to listOf("k.b"))))
        for (bad in listOf<Any>(listOf("x"), "x", mapOf("riskyAccessibilityPackages" to "x.y"),
                mapOf("knownInputMethodPackages" to listOf(1))))
            assertThrows(IllegalArgumentException::class.java) { SentomaruFlutterPlugin.deviceThreatOptions(bad) }
    }

    private class FakeActivity : Activity()

    /** An instance of an android.jar stub class without running its constructor (no mocking library in this module). */
    private fun <T> allocate(type: Class<T>): T {
        val f = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe").apply { isAccessible = true }
        val unsafe = f.get(null)
        @Suppress("UNCHECKED_CAST")
        return unsafe.javaClass.getMethod("allocateInstance", Class::class.java).invoke(unsafe, type) as T
    }

    private class Recording : ScreenMarks.Platform {
        val calls = mutableListOf<String>()
        var listener: ((MotionEvent) -> Unit)? = null
        var forwarded = 0
        override fun secure(activity: Activity, on: Boolean) { calls += "secure=$on" }
        override fun tap(activity: Activity, onTouch: (MotionEvent) -> Unit): Any { calls += "tap"; listener = onTouch; return "h" }
        override fun untap(activity: Activity, handle: Any) { calls += "untap" }
        override fun enableBehavior(activity: Activity) { calls += "behavior" }
        override fun forward(event: MotionEvent) { forwarded++ }
    }

    @Test fun touchesGoToTheMonitorsOnlyWhileAScreenIsMarked() {
        val p = Recording()
        val screens = ScreenMarks(p)
        screens.attach(allocate(FakeActivity::class.java))
        assertEquals(emptyList<String>(), p.calls) // nothing before a mark: an unmarked app is never touched
        screens.mark("checkout", secure = true)
        assertEquals(listOf("behavior", "tap", "secure=true"), p.calls)
        val event = allocate(MotionEvent::class.java)
        p.listener!!(event)
        assertEquals(1, p.forwarded)
        screens.unmark("checkout")
        p.listener!!(event)
        assertEquals(1, p.forwarded) // unmarked: the tap stays installed but forwards nothing
        assertEquals("secure=false", p.calls.last())
        screens.detach()
        assertEquals("untap", p.calls.last())
    }

    @Test fun secureFollowsTheMarksThatAskForIt() {
        val p = Recording()
        val screens = ScreenMarks(p)
        screens.attach(allocate(FakeActivity::class.java))
        screens.mark("cart", secure = false)
        assertTrue("secure=true" !in p.calls)
        screens.mark("checkout", secure = true)
        screens.unmark("cart")
        assertEquals(1, p.calls.count { it == "secure=true" })
        assertEquals(setOf("checkout"), screens.markedIds())
    }

    @Test fun marksMadeBeforeTheActivityApplyWhenItAttaches() {
        val p = Recording()
        val screens = ScreenMarks(p)
        screens.mark("checkout", secure = true)
        assertEquals(emptyList<String>(), p.calls)
        screens.attach(allocate(FakeActivity::class.java))
        assertEquals(listOf("behavior", "tap", "secure=true"), p.calls)
    }

    @Test fun theChannelRefusesABadScreenIdOrList() {
        val screens = ScreenMarks(Recording())
        val bad = SentomaruFlutterPlugin.screenCall(screens, "markScreen", { if (it == "screen") "Checkout!" else null })!!
        assertEquals("Invalid screen id", bad.exceptionOrNull()!!.message)
        assertTrue(SentomaruFlutterPlugin.screenCall(screens, "markScreen", { if (it == "screen") "checkout" else null })!!.isSuccess)
        assertEquals(setOf("checkout"), screens.markedIds())
        val store = MalwareListStore()
        val refused = SentomaruFlutterPlugin.screenCall(screens, "updateMalwareList",
            { mapOf("json" to "{}", "publicKey" to ByteArray(4))[it] }, store)!!
        assertEquals("Malware list refused", refused.exceptionOrNull()!!.message)
        assertNull(store.current())
        assertNull(SentomaruFlutterPlugin.screenCall(screens, "collectSignals", { null }))
    }
}
