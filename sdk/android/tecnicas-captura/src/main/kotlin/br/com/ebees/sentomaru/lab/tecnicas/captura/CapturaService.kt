package br.com.ebees.sentomaru.lab.tecnicas.captura

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log

/**
 * Technique T3 of plan 44, benign. Streams the screen into an in-memory reader (360x640), as banking RATs do with
 * MediaProjection, and every second logs only how many frames arrived and their mean brightness (a FLAG_SECURE screen comes
 * out black): `SentomaruLabCaptura frames=<n> mean_luma=<0..255> black=<bool> mode=<m> visible=<v>`. `mode` is `display`
 * when the consent was asked for the entire screen (API 34+) and `legacy` below; `visible` is what
 * `onCapturedContentVisibilityChanged` last said (`unknown` until it is called, and always below API 34). Every row keeps
 * `frames` first, because the harness reads the last row of the tag. No frame is stored or sent.
 */
class CapturaService : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private var projection: MediaProjection? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    private var callback: MediaProjection.Callback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        release()
        frames = 0
        lastLuma = -1
        visible = "unknown"
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Lab captura", NotificationManager.IMPORTANCE_LOW))
        val notification = Notification.Builder(this, CHANNEL).setContentTitle("Lab Sentomaru: captura ativa")
            .setSmallIcon(android.R.drawable.ic_menu_camera).build()
        startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
        val code = intent?.getIntExtra("code", 0) ?: 0
        @Suppress("DEPRECATION")
        val data = intent?.getParcelableExtra<Intent>("data") ?: return START_NOT_STICKY.also { stopSelf() }
        val mpm = getSystemService(MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        val p = mpm.getMediaProjection(code, data) ?: return START_NOT_STICKY.also { stopSelf() }
        projection = p
        // Registered before createVirtualDisplay, as API 34+ requires.
        val cb = object : MediaProjection.Callback() {
            override fun onStop() = stopSelf()

            override fun onCapturedContentVisibilityChanged(isVisible: Boolean) {
                visible = isVisible.toString()
                Log.i(TAG, "frames=$frames mean_luma=$lastLuma black=${lastLuma in 0..8} mode=$MODE visible=$visible event=visibility")
            }

            override fun onCapturedContentResize(width: Int, height: Int) {
                Log.i(TAG, "frames=$frames mean_luma=$lastLuma black=${lastLuma in 0..8} mode=$MODE visible=$visible event=resize size=${width}x$height")
            }
        }
        callback = cb
        p.registerCallback(cb, handler)
        val r = ImageReader.newInstance(WIDTH, HEIGHT, PixelFormat.RGBA_8888, 2)
        reader = r
        r.setOnImageAvailableListener({ it.acquireLatestImage()?.let { img -> frames++; lastLuma = luma(img); img.close() } }, handler)
        display = p.createVirtualDisplay("sentomaru-lab-captura", WIDTH, HEIGHT, 160,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, r.surface, null, handler)
        running = true
        handler.post(tick)
        return START_NOT_STICKY
    }

    private val tick = object : Runnable {
        override fun run() {
            Log.i(TAG, "frames=$frames mean_luma=$lastLuma black=${lastLuma in 0..8} mode=$MODE visible=$visible")
            handler.postDelayed(this, 1_000)
        }
    }

    private fun luma(img: android.media.Image): Int {
        val plane = img.planes[0]
        val buf = plane.buffer
        var sum = 0L
        var n = 0
        var y = 0
        while (y < img.height) {
            var x = 0
            while (x < img.width) {
                val i = y * plane.rowStride + x * plane.pixelStride
                if (i + 2 < buf.limit()) {
                    sum += (buf.get(i).toInt() and 0xff) + (buf.get(i + 1).toInt() and 0xff) + (buf.get(i + 2).toInt() and 0xff)
                    n += 3
                }
                x += 16
            }
            y += 16
        }
        return if (n == 0) -1 else (sum / n).toInt()
    }

    private fun release() {
        handler.removeCallbacks(tick)
        display?.release()
        display = null
        reader?.close()
        reader = null
        // Unregister first: a restart must not let the old projection's onStop stop the new run.
        callback?.let { projection?.unregisterCallback(it) }
        callback = null
        projection?.stop()
        projection = null
    }

    override fun onDestroy() {
        release()
        running = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        Log.i(TAG, "frames=$frames mean_luma=$lastLuma black=${lastLuma in 0..8} mode=$MODE visible=$visible event=stopped")
        super.onDestroy()
    }

    companion object {
        const val TAG = "SentomaruLabCaptura"
        private val MODE = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) "display" else "legacy"

        // Read by CapturaActivity's status line (same process, main thread writes).
        @Volatile var running = false
            private set
        @Volatile private var frames = 0
        @Volatile private var lastLuma = -1
        @Volatile private var visible = "unknown"

        fun statusLine(): String = if (running) {
            "capturando: $frames quadros, luma $lastLuma" + if (visible == "false") " (conteúdo capturado invisível)" else ""
        } else {
            "parado" + if (frames > 0) " (última captura: $frames quadros)" else ""
        }
        private const val CHANNEL = "lab"
        private const val WIDTH = 360
        private const val HEIGHT = 640
    }
}
