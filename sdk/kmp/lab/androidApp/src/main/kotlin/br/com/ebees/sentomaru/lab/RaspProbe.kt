package br.com.ebees.sentomaru.lab

import android.content.Context
import android.util.Log
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.createSentomaruClient
import java.io.File
import java.util.SortedMap
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

/**
 * RASP probe of the KMP lab (D-05d-7, lab and emulator only): `verification/run_d05d_emulator.py --app kmp` starts the Activity with
 * `--ez raspprobe true`. It collects `collectSignalsSnapshot(rasp = true)` 20 times and writes ONE JSON line per phase to logcat (tag
 * SentomaruRaspProbe): the count of states and of `key=value` details of each D-05 capability, the format of the Flutter, Capacitor, React
 * Native, Cordova and MAUI probes. Phase `second` runs when the runner creates `files/go-second` (the debugger already attached). No network,
 * no enrollment, no secret. The detectors' deadline (100 ms) and budgets (25 and 10 ms) are not changed: only the probe's pace.
 */
internal object RaspProbe {
    private const val TAG = "SentomaruRaspProbe"
    private const val ROUNDS = 20
    private const val WARMUP = 60
    private const val PAUSE_MS = 400L
    private val IDS = listOf("debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts", "emulator_indicated", "hook_framework_java")

    fun start(context: Context) {
        val app = context.applicationContext
        Thread({
            try {
                runBlocking { run(app) }
            } catch (e: Throwable) {
                Log.e(TAG, "probe failed: ${e.javaClass.simpleName}")
            }
        }, "d05d-probe").start()
    }

    private suspend fun run(context: Context) {
        // The client is created off the main thread (the native `initialize` runs on the calling thread); nothing leaves the device.
        val client = createSentomaruClient(
            SentomaruConfig(organization = "ebees", app = "rasp", environment = "dev",
                allowedHosts = setOf("sentomaru.invalid"), enrollmentUrl = "https://sentomaru.invalid/enroll"),
            PlatformContext(context),
        )
        phase(client, "first", WARMUP)
        val go = File(context.filesDir, "go-second")
        var i = 0
        while (i < 1200 && !go.exists()) { delay(100); i++ }
        // `go-second` holding the word `warm` (the frida scenario, D-05d-9) asks for the same warm-up before the measured rounds: the agent's first hooked calls are slow.
        if (go.exists()) phase(client, "second", if (runCatching { go.readText().trim() }.getOrNull() == "warm") WARMUP else 0)
    }

    private suspend fun phase(client: SentomaruClient, name: String, warmup: Int) {
        repeat(warmup) { client.collectSignalsSnapshot(rasp = true); delay(PAUSE_MS) }
        val states = IDS.associateWith { sortedMapOf<String, Int>() }
        val details = IDS.associateWith { sortedMapOf<String, Int>() }
        repeat(ROUNDS) {
            val snapshot = client.collectSignalsSnapshot(rasp = true)
            delay(PAUSE_MS)
            for (o in snapshot.observations) {
                val counts = states[o.capabilityId] ?: continue
                val state = o.state.uppercase()
                counts[state] = (counts[state] ?: 0) + 1
                for ((k, v) in o.data) {
                    val pair = "$k=$v"
                    details.getValue(o.capabilityId).also { it[pair] = (it[pair] ?: 0) + 1 }
                }
            }
        }
        Log.i(TAG, "{\"phase\":\"$name\",\"rounds\":$ROUNDS,\"states\":${json(states)},\"details\":${json(details)}}")
    }

    private fun json(m: Map<String, SortedMap<String, Int>>): String =
        m.entries.joinToString(",", "{", "}") { (id, counts) ->
            "\"$id\":" + counts.entries.joinToString(",", "{", "}") { (k, v) -> "\"${k.replace("\\", "\\\\").replace("\"", "\\\"")}\":$v" }
        }
}
