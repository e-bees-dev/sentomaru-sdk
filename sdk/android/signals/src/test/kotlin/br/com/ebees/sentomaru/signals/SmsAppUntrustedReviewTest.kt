package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.SmsAppUntrustedDetector
import org.junit.Assert.*
import org.junit.Test

/** Independent review of #914, finding A1 (fixed: the case runs, without `@Ignore`). */
class SmsAppUntrustedReviewTest {
    private val context: Context = object : android.content.ContextWrapper(null) {}
    private fun detect(env: PlatformEnvironment) = SmsAppUntrustedDetector(MalwareListStore(), env = env).detect(context)

    /**
     * A1: `Telephony.Sms.getDefaultSmsPackage` also answers null when the default SMS app is not visible to this app, when the app runs in a
     * profile where the SMS role is not available (work profile) and when the holder no longer has the components of the role. So null is
     * "nothing read", never "no risk".
     */
    @Test
    fun aNullDefaultSmsAppIsNeverNotDetected() {
        assertNotEquals(SignalState.NOT_DETECTED, detect(SmsAppUntrustedTest.SmsEnv(sms = null)).state)
    }
}
