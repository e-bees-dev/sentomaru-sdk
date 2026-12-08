package br.com.ebees.sentomaru.signals

import org.junit.Assert.assertEquals
import org.junit.Test

/** G10-1 (failures W-04, W-05 and W-08 of `G10_UI_SHIELD.md`): which marks a dialog or popup window gets, per API level and permission. */
class WindowShieldCoreTest {
    private class Recorder(private val refuse: Set<String> = emptySet()) : WindowShieldSteps {
        val calls = mutableListOf<String>()
        private fun step(name: String) {
            calls += name
            if (name in refuse) throw SecurityException("refused: $name")
        }

        override fun secure() = step("secure")
        override fun hideOverlay() = step("hideOverlay")
        override fun filterTouches() = step("filterTouches")
        override fun accessibilitySensitive() = step("accessibilitySensitive")
    }

    @Test
    fun api28GetsSecureFlagAndTouchFilterOnly() {
        val steps = Recorder()
        val result = WindowShieldCore.apply(28, overlayPermission = true, steps = steps)
        assertEquals(listOf("secure", "filterTouches"), steps.calls)
        assertEquals(ShieldedWindow(secure = true, hideOverlay = false, filterTouches = true, accessibilitySensitive = false), result)
    }

    @Test
    fun overlaysAreHiddenOnlyFromApi31WithThePermission() {
        val without = Recorder()
        assertEquals(false, WindowShieldCore.apply(35, overlayPermission = false, steps = without).hideOverlay)
        assertEquals(listOf("secure", "filterTouches", "accessibilitySensitive"), without.calls)

        val api30 = Recorder()
        assertEquals(false, WindowShieldCore.apply(30, overlayPermission = true, steps = api30).hideOverlay)
        assertEquals(listOf("secure", "filterTouches"), api30.calls)

        val api31 = Recorder()
        assertEquals(true, WindowShieldCore.apply(31, overlayPermission = true, steps = api31).hideOverlay)
        assertEquals(listOf("secure", "hideOverlay", "filterTouches"), api31.calls)
    }

    @Test
    fun api34GetsEveryMarkOnce() {
        val steps = Recorder()
        val result = WindowShieldCore.apply(34, overlayPermission = true, steps = steps)
        assertEquals(listOf("secure", "hideOverlay", "filterTouches", "accessibilitySensitive"), steps.calls)
        assertEquals(ShieldedWindow(secure = true, hideOverlay = true, filterTouches = true, accessibilitySensitive = true), result)
    }

    @Test
    fun aRefusedStepDoesNotSkipTheOthers() {
        val steps = Recorder(refuse = setOf("secure", "hideOverlay"))
        val result = WindowShieldCore.apply(35, overlayPermission = true, steps = steps)
        assertEquals(listOf("secure", "hideOverlay", "filterTouches", "accessibilitySensitive"), steps.calls)
        assertEquals(ShieldedWindow(secure = false, hideOverlay = false, filterTouches = true, accessibilitySensitive = true), result)
    }

    @Test
    fun aPopupWindowNeverAsksToHideOverlays() {
        val steps = Recorder()
        val result = WindowShieldCore.apply(35, overlayPermission = true, steps = steps, overlaySupported = false)
        assertEquals(listOf("secure", "filterTouches", "accessibilitySensitive"), steps.calls)
        assertEquals(false, result.hideOverlay)
    }

    @Test
    fun noneMeansNothingApplied() {
        assertEquals(ShieldedWindow(secure = false, hideOverlay = false, filterTouches = false, accessibilitySensitive = false), ShieldedWindow.NONE)
    }
}
