package br.com.ebees.sentomaru.sentomaru_flutter_sample

import android.os.Debug
import android.util.Log
import br.com.ebees.sentomaru.sdk.SentomaruLocationSharing
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

// FlutterFragmentActivity: o BiometricPrompt da chave de transação (roteiro de biometria do showcase) exige uma FragmentActivity.
class MainActivity : FlutterFragmentActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        // D-05d (sonda do RASP, lib/rasp_probe_main.dart): `--ez d05dwait true` faz uma thread esperar um depurador (a janela em que o
        // detector le `jdwp_waiting`); o runner anexa o `jdb` depois. Sem o extra, nada muda.
        if (extraOn(D05D_WAIT)) Thread { Debug.waitForDebugger() }.apply { isDaemon = true; start() }
        // Laboratorio de eventos (lib/lab_main.dart): log com tag no logcat e disparo sem toque pelos extras do Intent.
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, LAB_CHANNEL).setMethodCallHandler { call, result ->
            when (call.method) {
                "log" -> {
                    // So nome e resultado: o lado Dart ja tirou qualquer valor secreto.
                    Log.i(call.argument<String>("tag") ?: "SentomaruLab", call.argument<String>("line") ?: "")
                    result.success(null)
                }
                "launchFlags" -> result.success(
                    mapOf(
                        "auto" to extraOn(LAB_AUTO),
                        "policy" to extraOn(LAB_POLICY),
                        "filesDir" to filesDir.absolutePath,
                    )
                )
                // Prova #507: a fonte de localização do próprio SDK (permissão conferida a cada leitura; nunca logada).
                "location" -> result.success(
                    SentomaruLocationSharing.fromContext(this).source.lastKnown()?.let {
                        buildMap {
                            put("latitude", it.latitude)
                            put("longitude", it.longitude)
                            it.accuracyMeters?.let { m -> put("accuracyMeters", m) }
                        }
                    }
                )
                // Reabertura do app (showcase_enrollment.dart): id da instalação e dois status; nenhum segredo.
                "loadEnrollment" -> result.success(
                    getSharedPreferences(ENROLLMENT_PREFS, MODE_PRIVATE).all
                        .mapValues { it.value.toString() }.ifEmpty { null }
                )
                "saveEnrollment" -> {
                    getSharedPreferences(ENROLLMENT_PREFS, MODE_PRIVATE).edit().apply {
                        (call.arguments as Map<*, *>).forEach { (k, v) -> putString(k as String, v as String) }
                    }.apply()
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    /** `--ez labauto true`, `--es labauto 1` ou `--ei labauto 1` ligam; ausente, `false` ou `0` desligam. */
    private fun extraOn(name: String): Boolean {
        val value = intent?.extras?.get(name) ?: return false
        return when (value) {
            is Boolean -> value
            is Int -> value != 0
            is String -> value.isNotEmpty() && value != "0" && !value.equals("false", ignoreCase = true)
            else -> true
        }
    }

    private companion object {
        const val LAB_CHANNEL = "br.com.ebees.sentomaru.lab/native"
        const val ENROLLMENT_PREFS = "showcase_enrollment"
        const val LAB_AUTO = "labauto"
        const val LAB_POLICY = "labpolicy"
        const val D05D_WAIT = "d05dwait"
    }
}
