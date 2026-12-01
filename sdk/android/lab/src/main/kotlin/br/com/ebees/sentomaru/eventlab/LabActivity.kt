package br.com.ebees.sentomaru.eventlab

import android.app.Activity
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * Tela de botões do laboratório. Lançamento automático: `adb shell am start -n <pacote>/.LabActivity --ez labauto true`
 * (roteiro completo) ou `--ez labpolicy true` (roteiro e eventos das políticas) ou `--ez labteto true` (ensaio do teto, 1 avaliação) ou `--es labd19 adv-clean` (uma linha da matriz D-19).
 * A configuração vem de `lab-config.json` (armazenamento do app), nunca do repositório.
 */
class LabActivity : Activity() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var log: LabLog
    private var runner: LabRunner? = null
    private var config: LabConfig? = null
    private var configProblem: String? = null
    private val buttons = ArrayList<Button>()
    private lateinit var logView: TextView
    private lateinit var scroll: ScrollView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val logFile = File(getExternalFilesDir(null) ?: filesDir, "lab.log")
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.ROOT)
        log = LabLog(
            logcat = { Log.i(LabLog.TAG, it) },
            persist = { line -> try { logFile.appendText(line + "\n") } catch (_: Exception) { /* sem arquivo: o logcat basta */ } },
            smokeSink = { Log.i(LabLog.SMOKE_TAG, it) },
            now = { stamp.format(Date()) },
        )
        loadConfig()
        val splash = SplashView(this) { runOnUiThread { showLab() } }
        setContentView(splash)
        splash.start()
    }

    private fun loadConfig() {
        try {
            val text = listOfNotNull(getExternalFilesDir(null), filesDir).map { File(it, "lab-config.json") }.firstOrNull { it.isFile }?.readText()
                ?: try { assets.open("lab-config.json").bufferedReader().use { it.readText() } } catch (_: Exception) { null }
            if (text == null) { configProblem = "sem lab-config.json (veja o README)"; return }
            config = LabConfig.parse(text)
        } catch (e: LabFailure) { configProblem = e.code } catch (e: Exception) { configProblem = e.javaClass.simpleName }
    }

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun showLab() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(0xFF0C1D4A.toInt()); setPadding(dp(8), dp(28), dp(8), dp(8)) }
        scroll = ScrollView(this)
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(col, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        for (group in LabGroup.entries) {
            col.addView(TextView(this).apply { text = group.title; setTextColor(0xFFB8CCF2.toInt()); setTypeface(typeface, Typeface.BOLD); setPadding(dp(4), dp(10), 0, dp(4)) })
            val actions = LabAction.entries.filter { it.group == group }
            for (i in actions.indices step 2) {
                val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                for (a in actions.subList(i, minOf(i + 2, actions.size))) {
                    val b = Button(this).apply { text = a.label; isAllCaps = false; minHeight = dp(52); setOnClickListener { trigger(a) } }
                    buttons.add(b)
                    row.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                }
                col.addView(row)
            }
        }
        logView = TextView(this).apply { setTextColor(0xFFFFFFFF.toInt()); typeface = Typeface.MONOSPACE; textSize = 11f; setPadding(dp(4), dp(12), dp(4), dp(24)); gravity = Gravity.START }
        col.addView(logView)
        setContentView(root)

        log.onChange = { main.post { refreshLog() } }
        val cfg = config
        // O corredor existe mesmo sem configuração: as ações locais (D-19) não precisam dela; as demais respondem ERRO com o motivo.
        val problem = configProblem ?: "ausente"
        runner = LabRunner(LabSdk(applicationContext), log) { cfg ?: throw LabFailure(problem) }
        if (cfg == null) {
            log.line("Configuração", "ERRO", problem + " (só as ações D-19 funcionam)")
        } else {
            log.line("Laboratório pronto", "OK", "comece por Inicializar")
            when (LaunchMode.from { intent?.getBooleanExtra(it, false) == true }) {
                LaunchMode.AUTO -> trigger(LabAction.RUN_ALL)
                LaunchMode.POLICY -> { trigger(LabAction.RUN_ALL, LabAction.RUN_POLICY) }
                LaunchMode.CAP_REHEARSAL -> trigger(LabAction.TETO_ENSAIO)
                LaunchMode.NONE -> Unit
            }
        }
        // `--es labd19 <linha>`: roda uma linha da matriz D-19 sem tocar na tela (não precisa de configuração).
        intent?.getStringExtra("labd19")?.let { line ->
            val action = LabAction.fromD19Line(line)
            if (action != null) trigger(action) else log.line("D-19", "ERRO", "linha-desconhecida")
        }
        refreshLog()
    }

    private fun refreshLog() {
        logView.text = log.visible().joinToString("\n")
        scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
    }

    private fun trigger(vararg actions: LabAction) {
        val r = runner ?: run { log.line("Botão", "ERRO", configProblem ?: "sem configuração"); return }
        buttons.forEach { it.isEnabled = false }
        worker.execute {
            try { for (a in actions) r.execute(a) } finally { main.post { buttons.forEach { it.isEnabled = true } } }
        }
    }

    override fun onDestroy() { super.onDestroy(); worker.shutdown() }
}
