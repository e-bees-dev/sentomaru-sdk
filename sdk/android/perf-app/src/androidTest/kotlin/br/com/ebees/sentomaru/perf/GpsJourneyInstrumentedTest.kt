package br.com.ebees.sentomaru.perf

import android.app.Activity
import android.content.Intent
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.view.WindowManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.signals.SignalsCollector
import org.json.JSONObject
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Meta 5d (battery added by the product in a GPS journey), driven by `the vendor's run meta5d journey` (never in CI).
 * `meta5d` = `sdk` or `control`; absent, the test returns at once. Both sessions keep the same empty screen on, ask the GPS
 * provider for a fix every second and tick every `intervalMs` (default 8000, the ExampleApp signals cache period). The `sdk`
 * session adds, per tick, one D-05 signals collection, one session-signals collection and one P-256 signature with a key in
 * the AndroidKeyStore (the device work of one signed request; nothing is sent). Only counts leave the device: no coordinate.
 */
@RunWith(AndroidJUnit4::class)
class GpsJourneyInstrumentedTest {
    @Test
    fun journey() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val arguments = InstrumentationRegistry.getArguments()
        val session = arguments.getString("meta5d") ?: return
        require(session == "sdk" || session == "control") { "meta5d must be sdk or control" }
        RaspCost.requireWorkerThread()
        val durationMs = (arguments.getString("durationS")?.toLong() ?: 7200L) * 1000
        val intervalMs = arguments.getString("intervalMs")?.toLong() ?: 8000L
        val context = instrumentation.targetContext
        val host: Activity = instrumentation.startActivitySync(
            Intent(context, BaselineActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        instrumentation.runOnMainSync {
            host.setShowWhenLocked(true)
            host.setTurnScreenOn(true)
            host.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        val manager = context.getSystemService(LocationManager::class.java)!!
        var fixes = 0
        val listener = LocationListener { _: Location -> fixes++ }
        instrumentation.runOnMainSync {
            @Suppress("MissingPermission") // granted by `install -g`; a refusal throws and fails the run
            manager.requestLocationUpdates(LocationManager.GPS_PROVIDER, 1000L, 0f, listener, Looper.getMainLooper())
        }
        val key = newKey()
        val collector = RaspCost.collector()
        val sessionCollector = SignalsCollector(detectors = SignalsCollector.sessionDetectors())
        var ticks = 0
        var lateTicks = 0
        var signatures = 0
        var observations = 0
        var focusedTicks = 0
        val start = SystemClock.elapsedRealtime()
        try {
            while (true) {
                val due = start + ticks * intervalMs
                val now = SystemClock.elapsedRealtime()
                if (due - start >= durationMs) break
                if (now > due + intervalMs) lateTicks++
                if (now < due) Thread.sleep(due - now)
                if (host.hasWindowFocus()) focusedTicks++
                if (session == "sdk") {
                    observations += collector.snapshot(context).observations.size
                    observations += sessionCollector.snapshot(context).observations.size
                    Signature.getInstance("SHA256withECDSA").run {
                        initSign(key)
                        update(ByteArray(256) { ticks.toByte() })
                        sign()
                    }
                    signatures++
                }
                ticks++
            }
        } finally {
            instrumentation.runOnMainSync { manager.removeUpdates(listener) }
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS)
            host.finish()
            val result = JSONObject().put("session", session).put("durationS", durationMs / 1000)
                .put("intervalMs", intervalMs).put("ticks", ticks).put("lateTicks", lateTicks)
                .put("focusedTicks", focusedTicks).put("gpsFixes", fixes).put("signatures", signatures)
                .put("observations", observations).put("elapsedMs", SystemClock.elapsedRealtime() - start)
            instrumentation.addResults(Bundle().apply { putString("meta5d", result.toString()) })
        }
    }

    private fun newKey(): PrivateKey = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
        initialize(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build())
        generateKeyPair().private
    }

    private companion object {
        const val ALIAS = "meta5d-journey"
    }
}
