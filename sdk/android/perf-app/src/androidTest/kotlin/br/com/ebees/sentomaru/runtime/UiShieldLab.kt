package br.com.ebees.sentomaru.runtime

import android.app.Application

/**
 * w202 G05 (lab only): installs the injected runtime's ui-shield ([UiShield], package-private) in the perf lab app with the
 * policy the CLI would write in the manifest meta-data (mode, activities, hideOverlayWindows), parsed by the same
 * [UiShieldPolicy.parse]. The CLI path itself (meta-data read by the InitProvider) is covered by the CLI tests and by the
 * device proof; this seam only lets an emulator measure what the shield does to a screen. Installs once per process: the
 * runner starts one `am instrument` per case, so each case gets a fresh process.
 */
object UiShieldLab {
    fun install(application: Application, activity: String, hideOverlayWindows: Boolean): Boolean {
        val policy = UiShieldPolicy.parse(UiShieldPolicy.MODE_LISTED_ONLY, activity, hideOverlayWindows.toString()) ?: return false
        UiShield.install(application, policy)
        return true
    }
}
