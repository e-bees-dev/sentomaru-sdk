package br.com.ebees.sentomaru.lab.tecnicas.captura

import android.app.Activity
import android.content.Intent
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

/**
 * Asks the system for the screen-capture consent (the operator answers) and hands the grant to [CapturaService]. With the
 * extra `voltar=1` it moves its task to the back once the capture runs, so the lab target returns to the front.
 *
 * On API 34+ the consent is asked for the entire screen only (`createConfigForDefaultDisplay`): the "a single app" choice
 * would let the operator pick this app itself, and after `moveTaskToBack` there would be nothing to mirror (0 frames).
 * A status line shows what the service is doing, refreshed every second, so the operator can see that "parar" stopped it.
 */
class CapturaActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var status: TextView

    private val refresh = object : Runnable {
        override fun run() {
            status.text = CapturaService.statusLine()
            handler.postDelayed(this, 1_000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        status = TextView(this).apply { textSize = 18f; setPadding(0, 0, 0, 32) }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
            addView(status)
            addView(Button(this@CapturaActivity).apply {
                text = "iniciar captura"
                setOnClickListener {
                    if (CapturaService.running) {
                        toast("a captura já está ativa")
                        return@setOnClickListener
                    }
                    toast("pedindo a permissão de captura (escolha Tela inteira se aparecer a opção)")
                    val mpm = getSystemService(MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                    val consent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        mpm.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay())
                    } else {
                        mpm.createScreenCaptureIntent()
                    }
                    @Suppress("DEPRECATION")
                    startActivityForResult(consent, REQUEST)
                }
            })
            addView(Button(this@CapturaActivity).apply {
                text = "parar"
                setOnClickListener {
                    val wasRunning = CapturaService.running
                    stopService(Intent(this@CapturaActivity, CapturaService::class.java))
                    toast(if (wasRunning) "captura parada" else "nenhuma captura ativa")
                    status.text = CapturaService.statusLine()
                }
            })
        })
    }

    override fun onResume() {
        super.onResume()
        handler.post(refresh)
    }

    override fun onPause() {
        handler.removeCallbacks(refresh)
        super.onPause()
    }

    @Deprecated("Activity result API kept on purpose: no androidx dependency in the lab")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST) return
        if (resultCode != RESULT_OK || data == null) {
            toast("captura recusada no diálogo do sistema")
            return
        }
        startForegroundService(Intent(this, CapturaService::class.java).putExtra("code", resultCode).putExtra("data", data))
        toast("captura iniciada")
        if (intent?.getStringExtra("voltar") == "1") moveTaskToBack(true)
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    companion object {
        private const val REQUEST = 44
    }
}
