package br.com.ebees.sentomaru.lab

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.createSentomaruClient

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // D-05d-7 (lab and emulator only): `--ez d05dwait true` makes a thread wait for a debugger (`jdwp_waiting`); `--ez raspprobe true` runs RaspProbe.
        if (intent?.getBooleanExtra("d05dwait", false) == true) Thread({ android.os.Debug.waitForDebugger() }, "d05d-wait").apply { isDaemon = true }.start()
        if (intent?.getBooleanExtra("raspprobe", false) == true) RaspProbe.start(applicationContext)
        // lab-config.json: src/main/assets (ignorado pelo Git) ou, no aparelho, getExternalFilesDir (adb push). Nunca no repositório.
        val text = runCatching { assets.open("lab-config.json").use { it.readBytes().decodeToString() } }.getOrNull()
            ?: runCatching { java.io.File(getExternalFilesDir(null), "lab-config.json").readText() }.getOrNull()
        val ctx = applicationContext
        // O cliente é criado dentro do runner, fora da thread principal (o `initialize` nativo roda na thread de quem chama).
        setContent { LabApp(text, reattest = AndroidLabReattest(ctx)) { config -> createSentomaruClient(config, PlatformContext(ctx)) } }
    }
}
