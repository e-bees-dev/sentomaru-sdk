package br.com.ebees.sentomaru.lab.tecnicas.display

import android.app.Activity
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.os.Bundle
import android.util.Log
import android.widget.Button
import android.widget.LinearLayout

/**
 * Technique T9 of plan 44 (in part), benign: creates a public presentation display that shows only this app's own content
 * (no permission needed), the shape a casting or mirroring session has for `screen_shared`. It captures nothing.
 * One line per change: `SentomaruLabDisplay created=<bool>`. The extra `acao` = `criar` or `remover` does the same; with
 * `voltar=1` the activity then moves its task to the back (the display stays), so the lab target returns to the front.
 */
class DisplayActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
            addView(Button(this@DisplayActivity).apply { text = "criar"; setOnClickListener { create() } })
            addView(Button(this@DisplayActivity).apply { text = "remover"; setOnClickListener { remove() } })
        })
        when (intent?.getStringExtra("acao")) {
            "criar" -> create()
            "remover" -> remove()
        }
        if (intent?.getStringExtra("voltar") == "1") moveTaskToBack(true)
    }

    private fun create() {
        remove()
        val dm = getSystemService(DISPLAY_SERVICE) as DisplayManager
        val r = ImageReader.newInstance(640, 360, PixelFormat.RGBA_8888, 2)
        val flags = DisplayManager.VIRTUAL_DISPLAY_FLAG_PRESENTATION or DisplayManager.VIRTUAL_DISPLAY_FLAG_PUBLIC or
            DisplayManager.VIRTUAL_DISPLAY_FLAG_OWN_CONTENT_ONLY
        virtual = runCatching { dm.createVirtualDisplay("sentomaru-lab-display", 640, 360, 160, r.surface, flags) }.getOrNull()
        reader = r
        Log.i(TAG, "created=${virtual != null}")
    }

    private fun remove() {
        virtual?.release()
        reader?.close()
        virtual = null
        reader = null
        Log.i(TAG, "created=false")
    }

    companion object {
        const val TAG = "SentomaruLabDisplay"
        private var virtual: VirtualDisplay? = null
        private var reader: ImageReader? = null
    }
}
