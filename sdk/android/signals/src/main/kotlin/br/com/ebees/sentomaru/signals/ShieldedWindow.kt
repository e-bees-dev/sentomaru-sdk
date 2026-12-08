package br.com.ebees.sentomaru.signals

import android.annotation.SuppressLint
import android.os.Build
import android.view.View
import android.view.Window
import android.view.WindowManager

/**
 * G10-1: what [ScreenShield.protect] applied to one window, mark by mark. `false` means not applied: the API level has no such
 * call, the app lacks the permission (`HIDE_OVERLAY_WINDOWS` for [hideOverlay]), the window does not exist yet (a `PopupWindow`
 * not showing), or the platform refused the call. Nothing here says the window cannot be captured or read: it says which flags
 * were set.
 */
data class ShieldedWindow(
    /** `FLAG_SECURE` on the window: the system refuses screenshots and blanks recordings of it. */
    val secure: Boolean,
    /** `Window.setHideOverlayWindows(true)` (API 31, permission `HIDE_OVERLAY_WINDOWS`); never for a `PopupWindow`. */
    val hideOverlay: Boolean,
    /** `View.setFilterTouchesWhenObscured(true)` on the window's root view. */
    val filterTouches: Boolean,
    /** `View.setAccessibilityDataSensitive(YES)` on the window's root view (API 34). */
    val accessibilitySensitive: Boolean,
) {
    companion object {
        /** Nothing applied. */
        @JvmField
        val NONE = ShieldedWindow(secure = false, hideOverlay = false, filterTouches = false, accessibilitySensitive = false)
    }
}

/** The platform calls of one window, kept apart so that [WindowShieldCore] is tested without a device. */
internal interface WindowShieldSteps {
    fun secure()
    fun hideOverlay()
    fun filterTouches()
    fun accessibilitySensitive()
}

/** G10-1: which marks a window gets. Each one is tried on its own; one that throws is reported `false` and never skips the next. */
internal object WindowShieldCore {
    const val HIDE_OVERLAY_MIN_SDK = 31
    const val ACCESSIBILITY_SENSITIVE_MIN_SDK = 34

    fun apply(sdk: Int, overlayPermission: Boolean, steps: WindowShieldSteps, overlaySupported: Boolean = true): ShieldedWindow {
        val secure = attempt { steps.secure() }
        val hide = overlaySupported && sdk >= HIDE_OVERLAY_MIN_SDK && overlayPermission && attempt { steps.hideOverlay() }
        val filter = attempt { steps.filterTouches() }
        val sensitive = sdk >= ACCESSIBILITY_SENSITIVE_MIN_SDK && attempt { steps.accessibilitySensitive() }
        return ShieldedWindow(secure, hide, filter, sensitive)
    }

    private inline fun attempt(step: () -> Unit): Boolean = try {
        step()
        true
    } catch (_: Exception) {
        false
    }
}

/** A `Dialog`'s (or any) [Window], before or after it is shown. */
internal class WindowSteps(private val window: Window) : WindowShieldSteps {
    override fun secure() = window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

    // The core calls this only at API 31+ and after checking that the host app holds HIDE_OVERLAY_WINDOWS (Shield #2: the library
    // manifest declares no permission).
    @SuppressLint("MissingPermission")
    override fun hideOverlay() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) throw UnsupportedOperationException("API 31")
        window.setHideOverlayWindows(true)
    }

    override fun filterTouches() {
        window.decorView.filterTouchesWhenObscured = true
    }

    override fun accessibilitySensitive() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) throw UnsupportedOperationException("API 34")
        window.decorView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
    }
}

/** The window of a `PopupWindow` that is showing: its root view and layout parameters, updated through the window manager. */
internal class PopupSteps(private val root: View, private val params: WindowManager.LayoutParams) : WindowShieldSteps {
    override fun secure() {
        if (params.flags and WindowManager.LayoutParams.FLAG_SECURE != 0) return
        val manager = root.context.getSystemService(WindowManager::class.java) ?: throw IllegalStateException("no window manager")
        val previousFlags = params.flags
        params.flags = previousFlags or WindowManager.LayoutParams.FLAG_SECURE
        try {
            manager.updateViewLayout(root, params)
        } catch (error: Exception) {
            params.flags = previousFlags
            throw error
        }
    }

    override fun hideOverlay() = throw UnsupportedOperationException("no public call for a popup window")

    override fun filterTouches() {
        root.filterTouchesWhenObscured = true
    }

    override fun accessibilitySensitive() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) throw UnsupportedOperationException("API 34")
        root.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
    }
}
