package br.com.ebees.sentomaru.perf

import android.app.Activity
import android.app.Dialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager
import android.widget.PopupWindow
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.signals.ScreenShield
import br.com.ebees.sentomaru.signals.ShieldedWindow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * G10-1 (plan 44, F1 item 2): the windows a screen opens on its own (`Dialog`, bottom sheet, `PopupWindow`) do not inherit the
 * screen's marks; `ScreenShield.protect` puts them there. This test checks the marks on the window attributes and views
 * (failures W-01 to W-07 of `G10_UI_SHIELD.md`). It does not capture the screen: whether the system then refuses a capture
 * (W-09) or a non-tool accessibility service stops reading (W-10) is measured in the plan 44 techniques lab, not here.
 * Hosted by the perf lab app (BaselineActivity, which never touches the SDK), compiled in CI with `assembleDebugAndroidTest`; run
 * with `am instrument` on any device or emulator with API 28+; w225-10: the nightly `rasp-emulator` runs each case on its AVD
 * (`verification/run_ui_signals_emulator.py`). Nothing leaves the device.
 */
@RunWith(AndroidJUnit4::class)
class ShieldedWindowsInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private lateinit var host: Activity
    private val opened = mutableListOf<() -> Unit>()

    @Before
    fun start() {
        val context = instrumentation.targetContext
        host = instrumentation.startActivitySync(Intent(context, BaselineActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    @After
    fun stop() {
        onMain { opened.forEach { close -> runCatching(close) } }
        host.finish()
    }

    @Test
    fun controlDialogStaysUnmarked() { // W-01
        val dialog = onMain { newDialog().also { it.show() } }
        instrumentation.waitForIdleSync()
        assertFalse(onMain { secure(dialog.window!!.attributes) })
    }

    @Test
    fun dialogMarkedBeforeShowKeepsTheFlags() { // W-02
        val (dialog, result) = onMain {
            val d = newDialog()
            val r = ScreenShield.protect(d)
            assertTrue("FLAG_SECURE before the first frame", secure(d.window!!.attributes))
            d.show()
            d to r
        }
        instrumentation.waitForIdleSync()
        assertTrue(result.secure)
        assertTrue(result.filterTouches)
        assertEquals(Build.VERSION.SDK_INT >= 34, result.accessibilitySensitive)
        onMain {
            val window = dialog.window!!
            assertTrue(secure(window.attributes))
            assertTrue(window.decorView.filterTouchesWhenObscured)
            if (Build.VERSION.SDK_INT >= 34) assertTrue(window.decorView.isAccessibilityDataSensitive)
        }
    }

    @Test
    fun dialogMarkedAfterShowGetsTheFlag() { // W-03
        val dialog = onMain { newDialog().also { it.show() } }
        instrumentation.waitForIdleSync()
        val result = onMain { ScreenShield.protect(dialog) }
        instrumentation.waitForIdleSync()
        assertTrue(result.secure)
        assertTrue(onMain { secure(dialog.window!!.attributes) })
    }

    @Test
    fun hideOverlayFollowsThePermission() { // W-04
        val granted = host.checkSelfPermission(ScreenShield.HIDE_OVERLAY_PERMISSION) == PackageManager.PERMISSION_GRANTED
        val result = onMain { ScreenShield.protect(newDialog()) }
        assertEquals(Build.VERSION.SDK_INT >= 31 && granted, result.hideOverlay)
    }

    @Test
    fun popupNotShowingIsLeftAlone() { // W-06
        val result = onMain { ScreenShield.protect(newPopup()) }
        assertEquals(ShieldedWindow.NONE, result)
    }

    @Test
    fun popupShowingGetsTheFlag() { // W-07
        val popup = onMain { newPopup().also { it.showAtLocation(host.window.decorView, 0, 0, 0) } }
        instrumentation.waitForIdleSync()
        val result = onMain { ScreenShield.protect(popup) }
        instrumentation.waitForIdleSync()
        assertTrue(result.secure)
        assertTrue(result.filterTouches)
        assertFalse("no public call hides overlays for a popup window", result.hideOverlay)
        onMain {
            val root = popup.contentView.rootView
            assertTrue(secure(root.layoutParams as WindowManager.LayoutParams))
            assertTrue(root.filterTouchesWhenObscured)
        }
    }

    private fun newDialog(): Dialog = Dialog(host).apply {
        setContentView(TextView(host).apply { text = "G10-1" })
        opened += { dismiss() }
    }

    private fun newPopup(): PopupWindow =
        PopupWindow(TextView(host).apply { text = "G10-1" }, 200, 100).also { popup -> opened += { popup.dismiss() } }

    private fun secure(params: WindowManager.LayoutParams) = params.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    private fun <T> onMain(block: () -> T): T {
        var out: Result<T>? = null
        instrumentation.runOnMainSync { out = runCatching(block) }
        return out!!.getOrThrow()
    }
}
