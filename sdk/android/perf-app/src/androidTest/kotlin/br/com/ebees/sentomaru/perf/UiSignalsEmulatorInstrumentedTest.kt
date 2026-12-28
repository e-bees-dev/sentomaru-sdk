package br.com.ebees.sentomaru.perf

import android.app.Application
import android.app.Dialog
import android.app.UiAutomation
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.os.Build
import android.os.SystemClock
import android.view.Gravity
import android.view.View
import android.view.InputDevice
import android.view.MotionEvent
import android.view.Window
import android.view.WindowManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.runtime.UiShieldLab
import br.com.ebees.sentomaru.signals.ScreenShieldHost
import br.com.ebees.sentomaru.signals.SignalObservation
import br.com.ebees.sentomaru.signals.detectors.A11yRiskDetector
import br.com.ebees.sentomaru.signals.detectors.OverlayDetector
import br.com.ebees.sentomaru.signals.detectors.ScreenCaptureDetector
import br.com.ebees.sentomaru.signals.detectors.SyntheticInputDetector
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * w202 G05: the four UI signals (`overlay`, `a11y_risk`, `synthetic_input`, `screen_capture`) and the effect of the CLI's ui-shield,
 * measured on the AVD of the RASP emulator track (API 34 google_apis x86_64), with real system input and windows: touches are
 * injected through the input dispatcher (UiAutomation), the overlay is a window of ANOTHER app (the plan 44 technique app
 * `tecnicas-sobreposicao`, a different uid: only that sets the obscured flags), the accessibility service is the one of
 * `tecnicas-a11y`, and the screenshot is the system one (KEYCODE_SYSRQ). The marked screen is [MarkedProbeActivity].
 *
 * Run one case per `am instrument -e class ...#<case>` (each case needs its own process: the shields install once per process),
 * by `verification/run_ui_signals_emulator.py`, which installs the two technique apps first. Never on a phone by this runner,
 * never in the PR CI. The settings and app ops a case changes are put back in [cleanUp].
 *
 * Limits (also in the Android claims sheet): an emulator, not a device; an injected touch always carries a virtual device id on
 * this platform, so a real finger is never measured here; the accessibility-event flag of a dispatched gesture is not measured.
 *
 * w225-10 (plan 44 F1.2, G10-1): the ui-shield on the windows the marked screen opens on its own. A focusable [Dialog] in the
 * middle and a bottom sheet (a [Dialog] whose window is anchored at the bottom, full width: the window a material
 * `BottomSheetDialog` opens; the lab app has no material library, so the real class is not loaded) are shown over the marked
 * screen; without the shield the screenshot has the dialog's colour, with it the dialog window carries the marks and is not in
 * the screenshot. A `PopupWindow`, which never takes focus, is not seen by the shield (documented in `UiShield.java`).
 */
@RunWith(AndroidJUnit4::class)
class UiSignalsEmulatorInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context get() = instrumentation.targetContext
    // Not suppressing the other accessibility services: the a11y_risk case must see the one it enables.
    private val ui: UiAutomation by lazy { instrumentation.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES) }
    private var probe: MarkedProbeActivity? = null
    private var a11yBefore: Pair<String, String>? = null

    private val dialogs = mutableListOf<Dialog>()

    @After
    fun cleanUp() {
        instrumentation.runOnMainSync { dialogs.forEach { d -> runCatching { d.dismiss() } } }
        probe?.let { p -> instrumentation.runOnMainSync { p.finish() } }
        shell("am force-stop $OVERLAY_PKG") // its window goes with its process
        a11yBefore?.let { (services, enabled) ->
            shell("settings put secure enabled_accessibility_services ${services.ifEmpty { "null" }}")
            shell("settings put secure accessibility_enabled ${enabled.ifEmpty { "0" }}")
        }
    }

    // ---- overlay ----

    @Test
    fun overlayIsClearForATouchWithoutOverlay() {
        startProbe()
        drain()
        tapUnderOverlayStrip()
        val o = OverlayDetector().detect(context)
        assertEquals(o.detail.toString(), "clear", o.detail["result"])
        assertEquals("1", o.detail["touches"])
        assertEquals(1, MarkedProbeActivity.clicks.get())
    }

    @Test
    fun overlayIsObscuredUnderAnotherAppsWindow() {
        startProbe()
        showOverlay()
        drain()
        tapUnderOverlayStrip()
        val o = OverlayDetector().detect(context)
        assertEquals(o.detail.toString(), "obscured", o.detail["result"])
        assertEquals("1", o.detail["obscured"])
        // Without the ui-shield the obscured touch still becomes a click: that is what the shield changes.
        assertEquals(1, MarkedProbeActivity.clicks.get())
    }

    // ---- ui-shield (the runtime the CLI injects; policy parsed as from the manifest meta-data) ----

    @Test
    fun uiShieldHidesAnotherAppsOverlayOnTheMarkedScreen() {
        assumeTrue(Build.VERSION.SDK_INT >= 31) // setHideOverlayWindows
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, true))
        startProbe()
        showOverlay()
        drain()
        tapUnderOverlayStrip()
        val o = OverlayDetector().detect(context)
        assertEquals("the overlay window is hidden while the marked screen shows: " + o.detail, "clear", o.detail["result"])
        assertEquals(1, MarkedProbeActivity.clicks.get())
    }

    @Test
    fun uiShieldDropsATouchThatCameThroughAnOverlay() {
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, false))
        startProbe()
        showOverlay()
        drain()
        tapUnderOverlayStrip()
        val o = OverlayDetector().detect(context)
        // The screen still sees the touch (and the overlay signal counts it), but the filtered window never turns it into a click.
        assertEquals(o.detail.toString(), "obscured", o.detail["result"])
        assertEquals(0, MarkedProbeActivity.clicks.get())
    }

    @Test
    fun uiShieldMarksTheWindowItShields() {
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, true))
        val p = startProbe()
        onMain {
            val window = p.window
            assertTrue("FLAG_SECURE", window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
            assertTrue(window.decorView.filterTouchesWhenObscured)
            if (Build.VERSION.SDK_INT >= 34) assertTrue("accessibility data sensitive", window.decorView.isAccessibilityDataSensitive)
        }
    }

    @Test
    fun screenshotShowsTheProbeWithoutTheShield() {
        startProbe()
        assertEquals(MarkedProbeActivity.PROBE_COLOR, awaitPixel(MarkedProbeActivity.PROBE_COLOR, ::centerPixel))
    }

    @Test
    fun uiShieldKeepsTheProbeOutOfAScreenshot() {
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, true))
        val probe = startProbe()
        assertShieldKeepsOutOfAScreenshot(probe.window, MarkedProbeActivity.PROBE_COLOR, ::centerPixel)
    }

    // ---- a11y_risk ----

    @Test
    fun a11yRiskSeesAnEnabledServiceAsListedOrUnlisted() {
        a11yBefore = shell("settings get secure enabled_accessibility_services").trim().let { if (it == "null") "" else it } to
            shell("settings get secure accessibility_enabled").trim().let { if (it == "null") "" else it }
        assertNotEquals("listed", A11yRiskDetector(listOf(A11Y_PKG)).detect(context).detail["result"])
        shell("settings put secure enabled_accessibility_services $A11Y_SERVICE")
        shell("settings put secure accessibility_enabled 1")
        val listed = poll { A11yRiskDetector(listOf(A11Y_PKG)).detect(context).takeIf { it.detail["result"] == "listed" } }
        assertEquals("DETECTED", listed?.state?.name)
        assertEquals("unlisted_present", A11yRiskDetector(listOf("br.com.example.not.installed")).detect(context).detail["result"])
        shell("settings put secure enabled_accessibility_services null")
        shell("settings put secure accessibility_enabled 0")
        assertTrue("listed after the service was disabled",
            poll { A11yRiskDetector(listOf(A11Y_PKG)).detect(context).takeIf { it.detail["result"] != "listed" } } != null)
    }

    // ---- synthetic_input ----

    @Test
    fun syntheticInputFlagsAnInjectedTouchOnTheMarkedScreen() {
        startProbe()
        drain()
        assertFalse("injected_touch before any touch", indicators(SyntheticInputDetector().detect(context)).contains("injected_touch"))
        tapUnderOverlayStrip()
        val o = SyntheticInputDetector().detect(context)
        assertEquals(o.detail.toString(), "DETECTED", o.state.name)
        assertTrue(o.detail.toString(), indicators(o).contains("injected_touch"))
    }

    // ---- screen_capture ----

    @Test
    fun screenCaptureCountsASystemScreenshotOfTheMarkedScreen() {
        assumeTrue(Build.VERSION.SDK_INT >= 34) // registerScreenCaptureCallback
        ScreenShieldHost.install(context.applicationContext as Application, arrayOf(MarkedProbeActivity::class.java.name), "marked")
        startProbe()
        val before = ScreenCaptureDetector().detect(context)
        assertEquals(before.detail.toString(), "none", before.detail["result"])
        shell("input keyevent KEYCODE_SYSRQ")
        val captured = poll { ScreenCaptureDetector().detect(context).takeIf { it.detail["result"] == "captured" } }
        assertEquals("DETECTED", captured?.state?.name)
        assertEquals("1", captured?.detail?.get("captures"))
    }

    // ---- G10-1: dialogs and bottom sheets of the marked screen (w225-10, plan 44 F1.2) ----

    @Test
    fun dialogOfTheMarkedScreenIsInAScreenshotWithoutTheShield() {
        showDialog(startProbe(), bottomSheet = false)
        assertEquals(DIALOG_COLOR, awaitPixel(DIALOG_COLOR, ::centerPixel))
    }

    @Test
    fun bottomSheetOfTheMarkedScreenIsInAScreenshotWithoutTheShield() {
        showDialog(startProbe(), bottomSheet = true)
        assertEquals(DIALOG_COLOR, awaitPixel(DIALOG_COLOR, ::bottomPixel))
    }

    @Test
    fun uiShieldMarksADialogOfTheMarkedScreen() {
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, true))
        val dialog = showDialog(startProbe(), bottomSheet = false)
        assertTrue("FLAG_SECURE reaches the dialog window", poll { onMain { secure(dialog) }.takeIf { it } } == true)
        onMain {
            val decor = dialog.window!!.decorView
            assertTrue(decor.filterTouchesWhenObscured)
            if (Build.VERSION.SDK_INT >= 34) assertTrue("accessibility data sensitive", decor.isAccessibilityDataSensitive)
        }
    }

    @Test
    fun uiShieldKeepsADialogOfTheMarkedScreenOutOfAScreenshot() {
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, true))
        val dialog = showDialog(startProbe(), bottomSheet = false)
        assertShieldKeepsOutOfAScreenshot(dialog.window!!, DIALOG_COLOR, ::centerPixel)
    }

    @Test
    fun uiShieldKeepsABottomSheetOfTheMarkedScreenOutOfAScreenshot() {
        assertTrue(UiShieldLab.install(context.applicationContext as Application, MarkedProbeActivity::class.java.name, true))
        val sheet = showDialog(startProbe(), bottomSheet = true)
        assertShieldKeepsOutOfAScreenshot(sheet.window!!, DIALOG_COLOR, ::bottomPixel)
    }

    // ---- helpers ----

    /** A focusable dialog of the marked screen in a solid colour: 600 x 600 in the middle, or full width at the bottom. */
    private fun showDialog(owner: MarkedProbeActivity, bottomSheet: Boolean): Dialog {
        val dialog = onMain {
            Dialog(owner).apply {
                setContentView(View(owner).apply { setBackgroundColor(DIALOG_COLOR) })
                window!!.setDimAmount(0f)
                if (bottomSheet) {
                    window!!.setGravity(Gravity.BOTTOM)
                    window!!.setLayout(WindowManager.LayoutParams.MATCH_PARENT, SHEET_HEIGHT)
                } else {
                    window!!.setLayout(DIALOG_SIZE, DIALOG_SIZE)
                }
                dialogs += this
                show()
            }
        }
        assertTrue("the dialog takes the focus", poll { onMain { dialog.window!!.decorView.hasWindowFocus() }.takeIf { it } } == true)
        instrumentation.waitForIdleSync()
        return dialog
    }

    private fun secure(dialog: Dialog) = dialog.window!!.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    /** Inside the bottom sheet: the middle of its height, above the navigation bar. */
    private fun bottomPixel(): Int {
        SystemClock.sleep(500)
        val shot = ui.takeScreenshot() ?: throw AssertionError("no screenshot")
        val y = onMain { dialogs.last().window!!.decorView.let { d -> IntArray(2).also(d::getLocationOnScreen)[1] + d.height / 2 } }
        return shot.getPixel(shot.width / 2, y.coerceIn(0, shot.height - 1)) or Color.BLACK // opaque
    }

    private fun startProbe(): MarkedProbeActivity {
        MarkedProbeActivity.clicks.set(0)
        val p = instrumentation.startActivitySync(Intent(context, MarkedProbeActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            as MarkedProbeActivity
        probe = p
        instrumentation.waitForIdleSync()
        return p
    }

    /** The technique app's half-transparent, never-touchable strip (600 px from the top) over every app; the probe comes back on top. */
    private fun showOverlay() {
        shell("appops set $OVERLAY_PKG SYSTEM_ALERT_WINDOW allow")
        shell("am start -W -n $OVERLAY_PKG/.SobreposicaoActivity --es modo parcial --es voltar 1")
        assertTrue("the marked screen is back in front", poll { onMain { probe!!.hasWindowFocus() }.takeIf { it } } == true)
        assertTrue("the technique app shows its overlay window",
            poll { shell("dumpsys window windows").takeIf { it.contains("ty=APPLICATION_OVERLAY") } } != null)
        SystemClock.sleep(500)
    }

    /** Clears what the shared monitors hold (an earlier read, the probe's own start). */
    private fun drain() {
        OverlayDetector().detect(context)
        SyntheticInputDetector().detect(context)
    }

    /** One tap (DOWN, UP) through the input dispatcher, inside the technique app's strip. */
    private fun tapUnderOverlayStrip() {
        val x = onMain { probe!!.window.decorView.width / 2f }
        val down = SystemClock.uptimeMillis()
        for ((action, time) in listOf(MotionEvent.ACTION_DOWN to down, MotionEvent.ACTION_UP to down + 60)) {
            val event = MotionEvent.obtain(down, time, action, x, STRIP_Y, 0).apply { source = InputDevice.SOURCE_TOUCHSCREEN }
            assertTrue("injectInputEvent", ui.injectInputEvent(event, true))
            event.recycle()
        }
        instrumentation.waitForIdleSync()
    }

    private fun centerPixel(): Int {
        SystemClock.sleep(500)
        val shot = ui.takeScreenshot() ?: throw AssertionError("no screenshot")
        return shot.getPixel(shot.width / 2, shot.height / 2) or Color.BLACK // opaque
    }

    /**
     * A positive screenshot control waits for the exact colour: on 25/12/2026 (run 51758928487) one shot of the probe read
     * 0xFFFC0000 instead of 0xFFFF0000. The hypothesis, not proven, is a frame not yet fully drawn. Returns the last pixel read,
     * which the caller asserts.
     */
    private fun awaitPixel(expected: Int, read: () -> Int): Int {
        var last = read()
        val end = SystemClock.uptimeMillis() + 10_000
        while (last != expected && SystemClock.uptimeMillis() < end) last = read()
        return last
    }

    /**
     * The shield's effect on the screenshot, with its control on the same window. "Not the exact colour" alone would accept an
     * off-colour frame such as the 0xFFFC0000 of run 51758928487, and one shot alone could come before the window is drawn, so:
     * the shield set FLAG_SECURE; no shade of [color] in any shot for 2 s as the shield left it; without the flag the same window
     * is captured in the exact [color]; with the flag back, the shade goes away and stays away for 2 s. A shield that does not
     * set the flag fails on the first assertion.
     */
    private fun assertShieldKeepsOutOfAScreenshot(window: Window, color: Int, read: () -> Int) {
        val secureSet = { window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0 }
        assertTrue("the shield set FLAG_SECURE", poll { onMain { secureSet() }.takeIf { it } } == true)
        assertNoShadeFor2s(color, read, "as the shield left it, the window is in the screenshot: ")
        onMain { window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
        val open = awaitPixel(color, read)
        assertEquals("control: without the flag the same window is captured", hex(color), hex(open))
        onMain { window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) }
        var secured = read()
        val end = SystemClock.uptimeMillis() + 10_000
        while (isShadeOf(secured, color) && SystemClock.uptimeMillis() < end) secured = read()
        assertNoShadeFor2s(color, read, "with the flag back, the window is still in the screenshot: ")
    }

    /** Every shot taken during 2 s (each [read] waits 500 ms before it) is free of [color]. */
    private fun assertNoShadeFor2s(color: Int, read: () -> Int, message: String) {
        val end = SystemClock.uptimeMillis() + 2_000
        do {
            val pixel = read()
            assertFalse(message + hex(pixel), isShadeOf(pixel, color))
        } while (SystemClock.uptimeMillis() < end)
    }

    /**
     * Whether [color]'s channel (an opaque primary) is at least 32 in [pixel] and at least twice each of the other two. It is not a
     * test of visibility: a fainter frame, or one blended with a light or another colour, answers false.
     */
    private fun isShadeOf(pixel: Int, color: Int): Boolean {
        val channels = { c: Int -> listOf(Color.red(c), Color.green(c), Color.blue(c)) }
        val main = channels(color).indexOf(255)
        require(main >= 0) { "a primary colour" }
        val p = channels(pixel)
        return p[main] >= 32 && p.filterIndexed { i, _ -> i != main }.all { p[main] >= 2 * it }
    }

    private fun hex(color: Int) = "#%08X".format(color)

    private fun indicators(o: SignalObservation) = o.detail["indicators"].orEmpty().split(",")

    private fun shell(command: String): String =
        ui.executeShellCommand(command).let { fd -> android.os.ParcelFileDescriptor.AutoCloseInputStream(fd).use { String(it.readBytes()) } }

    private fun <T : Any> poll(timeoutMs: Long = 10_000, read: () -> T?): T? {
        val end = SystemClock.uptimeMillis() + timeoutMs
        while (true) {
            read()?.let { return it }
            if (SystemClock.uptimeMillis() > end) return null
            SystemClock.sleep(250)
        }
    }

    private fun <T> onMain(block: () -> T): T {
        var result: Result<T>? = null
        instrumentation.runOnMainSync { result = runCatching(block) }
        return result!!.getOrThrow()
    }

    companion object {
        const val OVERLAY_PKG = "br.com.ebees.sentomaru.lab.tecnicas.sobreposicao"
        const val A11Y_PKG = "br.com.ebees.sentomaru.lab.tecnicas.a11y"
        const val A11Y_SERVICE = "$A11Y_PKG/$A11Y_PKG.LabA11yService"
        // Inside the technique app's 600 px strip (gravity top, layout in screen), on a full-screen probe.
        const val STRIP_Y = 300f
        // w225-10: the dialog colour (the probe is red), and the sizes of the middle dialog and of the bottom sheet.
        const val DIALOG_COLOR = Color.BLUE
        const val DIALOG_SIZE = 600
        const val SHEET_HEIGHT = 500
    }
}
