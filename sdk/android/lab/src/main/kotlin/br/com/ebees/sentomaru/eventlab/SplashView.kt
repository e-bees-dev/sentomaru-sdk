package br.com.ebees.sentomaru.eventlab

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.view.View
import android.view.animation.LinearInterpolator
import kotlin.math.sin

/**
 * Abertura do laboratório (especificação, seção 3): gradiente #060A1C→#0C1D4A, halo #2A6BFF (opacidade máx. 0,55) que
 * pulsa de leve, logo a 72% da largura centrado a 44% da altura (escala 0,94→1,00 na entrada), legenda #B8CCF2 e barra
 * #4D9EFF a 88% da altura (34% da largura). Entrada 0,9 s, parada 1,6 s, saída 0,6 s.
 */
class SplashView(context: Context, private val onDone: () -> Unit) : View(context) {
    private val fadeIn = 0.9f; private val hold = 1.6f; private val fadeOut = 0.6f
    private var t = 0f
    private val logo = BitmapFactory.decodeResource(resources, R.drawable.sentomaru_logo)
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { textAlign = Paint.Align.CENTER }
    private val anim = ValueAnimator.ofFloat(0f, fadeIn + hold + fadeOut).apply {
        duration = ((fadeIn + hold + fadeOut) * 1000).toLong(); interpolator = LinearInterpolator()
        addUpdateListener { t = it.animatedValue as Float; invalidate() }
        addListener(object : android.animation.AnimatorListenerAdapter() { override fun onAnimationEnd(a: android.animation.Animator) { onDone() } })
    }

    fun start() = anim.start()

    private fun ease(x: Float): Float { val c = x.coerceIn(0f, 1f); return c * c * (3f - 2f * c) }

    override fun onDetachedFromWindow() { anim.cancel(); super.onDetachedFromWindow() }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat(); val h = height.toFloat()
        val inT = ease(t / fadeIn); val outT = 1f - ease((t - fadeIn - hold) / fadeOut); val a = inT * outT

        paint.shader = LinearGradient(0f, 0f, 0f, h, Color.parseColor("#060A1C"), Color.parseColor("#0C1D4A"), Shader.TileMode.CLAMP)
        paint.alpha = (255 * outT).toInt()
        canvas.drawRect(0f, 0f, w, h, paint)

        val lw = w * 0.72f; val lh = lw * logo.height / logo.width
        val scale = 0.94f + 0.06f * inT
        val cx = w / 2f; val cy = h * 0.44f

        val hs = lw * 0.75f
        val pulse = 0.85f + 0.15f * sin((t * 1.6f).toDouble()).toFloat()
        paint.shader = RadialGradient(cx, cy, hs, Color.argb((255 * 0.55f * a * pulse).toInt(), 0x2A, 0x6B, 0xFF), Color.argb(0, 0x2A, 0x6B, 0xFF), Shader.TileMode.CLAMP)
        paint.alpha = 255
        canvas.drawCircle(cx, cy, hs, paint)

        paint.shader = null; paint.alpha = (255 * a).toInt()
        canvas.drawBitmap(logo, null, RectF(cx - lw * scale / 2f, cy - lh * scale / 2f, cx + lw * scale / 2f, cy + lh * scale / 2f), paint)

        text.color = Color.argb((255 * a * 0.85f).toInt(), 0xB8, 0xCC, 0xF2); text.textSize = maxOf(14f * resources.displayMetrics.density, h * 0.018f)
        canvas.drawText("Laboratório de eventos · HML", cx, cy + lh * 0.75f, text)

        val bw = w * 0.34f; val bh = maxOf(3f, h * 0.0035f); val bx = (w - bw) / 2f; val by = h * 0.88f
        paint.color = Color.argb((255 * 0.12f * a).toInt(), 255, 255, 255)
        canvas.drawRect(bx, by, bx + bw, by + bh, paint)
        val p = ease(minOf(1f, t / (fadeIn + hold)))
        paint.color = Color.argb((255 * a).toInt(), 0x4D, 0x9E, 0xFF)
        canvas.drawRect(bx, by, bx + bw * p, by + bh, paint)
    }
}
