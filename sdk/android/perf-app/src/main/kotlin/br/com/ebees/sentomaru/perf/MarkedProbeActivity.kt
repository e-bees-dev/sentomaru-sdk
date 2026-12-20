package br.com.ebees.sentomaru.perf

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import br.com.ebees.sentomaru.signals.ObscuredTouchMonitor
import java.util.concurrent.atomic.AtomicInteger

/**
 * w202 G05 (lab only): the "marked screen" of the UI signals emulator test (UiSignalsEmulatorInstrumentedTest). One full-screen
 * view in a solid colour (so a screenshot can tell whether the screen was captured), every touch handed to the shared
 * [ObscuredTouchMonitor] from `dispatchTouchEvent` (as an app marks a payment screen), and the clicks that reach the view
 * counted apart: a touch the window filters as obscured is seen by the monitor but never becomes a click. Never touches the
 * network nor the SDK client; nothing leaves the device.
 */
class MarkedProbeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(View(this).apply {
            setBackgroundColor(PROBE_COLOR)
            setOnClickListener { clicks.incrementAndGet() }
        })
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        ObscuredTouchMonitor.shared.onTouch(event)
        return super.dispatchTouchEvent(event)
    }

    companion object {
        const val PROBE_COLOR = Color.RED
        val clicks = AtomicInteger()
    }
}
