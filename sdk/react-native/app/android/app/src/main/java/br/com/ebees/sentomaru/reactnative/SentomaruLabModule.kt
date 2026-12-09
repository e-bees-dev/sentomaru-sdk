package br.com.ebees.sentomaru.reactnative

import android.util.Log
import com.facebook.react.ReactPackage
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.uimanager.ViewManager
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Laboratório de eventos (app/lab): a ponte do app com o aparelho. `log` escreve a linha no logcat com a tag
 * (`SentomaruLab` ou `SentomaruSmoke`) e copia em `lab.log` na pasta de arquivos do app; `launchFlags` lê os extras do
 * Intent (`labauto`, `labpolicy`); `readConfig` devolve o `lab-config.json` (arquivo no aparelho vale mais que o asset do
 * build). O texto já vem sem valor secreto do lado JS; aqui não há decisão nenhuma.
 */
class SentomaruLabModule(private val context: ReactApplicationContext) : ReactContextBaseJavaModule(context) {
    override fun getName(): String = NAME

    @ReactMethod
    fun log(tag: String, line: String) {
        Log.i(tag, line)
        try {
            val stamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            synchronized(LOCK) { File(context.filesDir, LOG_FILE).appendText("$stamp $tag $line\n") }
        } catch (_: Exception) {
            // O arquivo é cópia de conveniência: o logcat já tem a linha.
        }
    }

    @ReactMethod
    fun launchFlags(promise: Promise) {
        val map = Arguments.createMap()
        map.putBoolean("auto", extraOn(LAB_AUTO))
        map.putBoolean("policy", extraOn(LAB_POLICY))
        map.putBoolean("raspProbe", extraOn(RASP_PROBE))
        map.putString("filesDir", context.filesDir.absolutePath)
        promise.resolve(map)
    }

    @ReactMethod
    fun readConfig(promise: Promise) {
        try {
            val onDevice = listOfNotNull(context.getExternalFilesDir(null), context.filesDir)
                .map { File(it, CONFIG_FILE) }.firstOrNull { it.isFile }
            val text = onDevice?.readText()
                ?: runCatching { context.assets.open(CONFIG_FILE).bufferedReader().use { it.readText() } }.getOrNull()
            promise.resolve(text)
        } catch (_: Exception) {
            promise.resolve(null)
        }
    }

    /** D-05d: o arquivo `name` existe na pasta de arquivos do app (a sonda do RASP espera `go-second`, criado pelo runner). */
    @ReactMethod
    fun fileExists(name: String, promise: Promise) {
        promise.resolve(name.matches(Regex("[a-z0-9-]{1,32}")) && File(context.filesDir, name).isFile)
    }

    /** `--ez labauto true`, `--es labauto 1` ou `--ei labauto 1` ligam; ausente, `false` ou `0` desligam. */
    private fun extraOn(name: String): Boolean {
        val value = context.currentActivity?.intent?.extras?.get(name) ?: return false
        return when (value) {
            is Boolean -> value
            is Int -> value != 0
            is String -> value.isNotEmpty() && value != "0" && !value.equals("false", ignoreCase = true)
            else -> true
        }
    }

    companion object {
        const val NAME = "SentomaruLab"
        private const val LOG_FILE = "lab.log"
        private const val CONFIG_FILE = "lab-config.json"
        private const val LAB_AUTO = "labauto"
        private const val LAB_POLICY = "labpolicy"
        private const val RASP_PROBE = "raspprobe"
        private val LOCK = Any()
    }
}

class SentomaruLabPackage : ReactPackage {
    override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
        listOf(SentomaruLabModule(reactContext))

    override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> = emptyList()
}
