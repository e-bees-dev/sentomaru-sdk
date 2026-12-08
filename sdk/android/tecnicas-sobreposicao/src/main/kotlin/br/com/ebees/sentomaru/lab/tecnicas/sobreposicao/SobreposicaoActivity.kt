package br.com.ebees.sentomaru.lab.tecnicas.sobreposicao

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout

/**
 * Technique T2/T4 of plan 44, benign. Draws one window over every app, never touchable itself, so touches go to the app
 * below marked as obscured:
 *  - `parcial`: a half-transparent strip (alpha 0.5, under the platform's 0.8 limit for untrusted touches, API 31+);
 *  - `preta`: an opaque full-screen black window (what device-takeover trojans draw while they act). From API 31 the
 *    platform blocks touches through it, which is part of what is measured.
 * The mode can also come as an extra (`modo` = `parcial`, `preta` or `off`); with the extra `voltar=1` the activity then
 * moves its task to the back, so the app that was in front (the lab target, on the screen the operator opened) returns
 * with its state; the overlay window stays. One line per change:
 * `SentomaruLabSobreposicao mode=<m> allowed=<bool> shown=<bool>`.
 */
class SobreposicaoActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
            for (m in listOf("parcial", "preta", "off")) addView(Button(this@SobreposicaoActivity).apply {
                text = m
                setOnClickListener { apply(m) }
            })
            addView(Button(this@SobreposicaoActivity).apply {
                text = "permissão"
                setOnClickListener {
                    startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
                }
            })
        })
        intent?.getStringExtra("modo")?.let { apply(it) }
        if (intent?.getStringExtra("voltar") == "1") moveTaskToBack(true)
    }

    private fun apply(mode: String) {
        val wm = applicationContext.getSystemService(WINDOW_SERVICE) as WindowManager
        current?.let { runCatching { wm.removeView(it) } }
        current = null
        val allowed = Settings.canDrawOverlays(this)
        if (mode == "off" || !allowed || mode !in setOf("parcial", "preta")) {
            Log.i(TAG, "mode=$mode allowed=$allowed shown=false")
            return
        }
        val full = mode == "preta"
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            if (full) WindowManager.LayoutParams.MATCH_PARENT else 600,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP
            alpha = if (full) 1f else 0.5f
        }
        val view = View(applicationContext).apply { setBackgroundColor(if (full) Color.BLACK else Color.RED) }
        val shown = runCatching { wm.addView(view, params) }.isSuccess
        if (shown) current = view
        Log.i(TAG, "mode=$mode allowed=$allowed shown=$shown")
    }

    companion object {
        const val TAG = "SentomaruLabSobreposicao"
        private var current: View? = null
    }
}
