package br.com.ebees.sentomaru.perf

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.signals.SignalsCollector
import br.com.ebees.sentomaru.signals.detectors.NativeInstrumentationDetector
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import org.junit.Test
import org.junit.runner.RunWith

/**
 * D-19 (#752): the `native_instrumentation` detector against real instrumentation on the AVD of the RASP emulator track, driven
 * by `verification/run_d19_native_instrumentation_emulator.py` (never on a physical device, never in the PR CI). The detector is
 * the SDK's own (`SignalsCollector.instrumentationDetectors()`), each round guarded like the collector (`RaspCost.detectOnce`).
 * Argument `d19native`; absent, the test returns at once, so a plain `connectedDebugAndroidTest` stays green:
 * - `steps`: phase `clean` (nothing attached), then the status `d19Native=trace` asks the runner to attach a ptrace tracer
 *   (`strace -p` as root) and to create the go marker; phase `traced`. Status `d19Native=untrace`: the runner stops the tracer,
 *   the test waits for its own `TracerPid` to drop to 0. Status `d19Native=server`: the runner starts the pinned frida-server
 *   and attaches it to this process (`verification/rasp/frida/d19-native-attach.js`, which rewrites nothing); phase `server`.
 * - `gadget` (a fresh process: an agent of the `steps` run could leave traces): phase `before`, then the status
 *   `d19Native=gadget` asks the runner to copy the pinned frida-gadget (listen mode, `on_load: resume`) into this app's
 *   `files` directory; the test loads it from the app's class loader (`LabNativeLoad`) and waits for the gadget's listener;
 *   phase `gadget`.
 * Each step waits up to `waitS` (default 90) seconds for its go marker `d19-native-go-<step>` in this app's files directory; a
 * step that never got it ends the run without the phases after it (the runner counts the case as not proven). The JSON (states
 * and details of `native_instrumentation`, fixed codes only) goes to the instrumentation result `d19native`.
 */
@RunWith(AndroidJUnit4::class)
class NativeInstrumentationEmulatorInstrumentedTest {

    @Test
    fun native_instrumentation() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val arguments = InstrumentationRegistry.getArguments()
        val mode = arguments.getString("d19native") ?: return
        RaspCost.requireWorkerThread()
        val context = instrumentation.targetContext
        val rounds = arguments.getString("rounds")?.toInt() ?: 20
        require(rounds in 1..500) { "rounds must be 1..500" }
        val waitMs = (arguments.getString("waitS")?.toLong() ?: 90) * 1_000
        val detectors = SignalsCollector.instrumentationDetectors()
        val take = {
            val tally = Tally()
            repeat(rounds) { detectors.forEach { tally.countOnly(RaspCost.detectOnce(it, context)) } }
            tally.toJson(samples = false)
        }
        val files = context.filesDir // created here, so the runner can copy into it
        STEPS.forEach { File(files, GO + it).delete() }
        val step = { name: String ->
            instrumentation.sendStatus(STATUS_CODE, Bundle().apply { putString("d19Native", name) })
            val go = File(files, GO + name)
            val got = poll(waitMs) { go.exists() }
            go.delete()
            got
        }
        val result = JSONObject().put("mode", mode).put("rounds", rounds)
            .put("debuggable", context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0)
            .put("selinuxDomain", RaspCost.selinuxDomain())
        val phases = JSONObject()
        val steps = JSONObject()
        try {
            when (mode) {
                "steps" -> run {
                    phases.put("clean", take())
                    if (!step("trace").also { steps.put("trace", it) }) return@run
                    steps.put("tracerSeen", poll(10_000) { tracerPid() > 0 })
                    phases.put("traced", take())
                    if (!step("untrace").also { steps.put("untrace", it) }) return@run
                    steps.put("tracerCleared", poll(15_000) { tracerPid() == 0 })
                    if (!step("server").also { steps.put("server", it) }) return@run
                    phases.put("server", take())
                }
                "gadget" -> run {
                    phases.put("before", take())
                    if (!step("gadget").also { steps.put("gadget", it) }) return@run
                    val loaded = try {
                        LabNativeLoad.load(File(files, GADGET).absolutePath)
                        true
                    } catch (e: UnsatisfiedLinkError) {
                        steps.put("gadgetError", linkErrorCode(e.message))
                        false
                    } catch (e: SecurityException) {
                        steps.put("gadgetError", "security")
                        false
                    }
                    steps.put("gadgetLoaded", loaded)
                    if (!loaded) return@run
                    steps.put("gadgetListening", poll(10_000) { portOpen() })
                    phases.put("gadget", take())
                }
                else -> throw IllegalArgumentException("d19native must be steps or gadget")
            }
        } finally {
            instrumentation.addResults(Bundle().apply {
                putString("d19native", result.put("steps", steps).put("phases", phases).toString())
            })
        }
    }

    /** `TracerPid` of this process (the thread-group leader's status), -1 when unreadable. */
    private fun tracerPid(): Int = try {
        File("/proc/self/status").readLines().firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')?.trim()?.toIntOrNull() ?: -1
    } catch (e: Exception) {
        -1
    }

    private fun portOpen(): Boolean = try {
        Socket().use { it.connect(InetSocketAddress("127.0.0.1", NativeInstrumentationDetector.FRIDA_PORT), 200); true }
    } catch (e: Exception) {
        false
    }

    /** A fixed code for a failed load (never the message itself: it carries a path). */
    private fun linkErrorCode(message: String?): String {
        val m = message.orEmpty().lowercase()
        return when {
            "namespace" in m || "not accessible" in m -> "namespace"
            "permission denied" in m -> "permission"
            "no such file" in m || "not found" in m -> "missing"
            else -> "other"
        }
    }

    private fun poll(timeoutMs: Long, condition: () -> Boolean): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (System.nanoTime() < deadline) {
            if (condition()) return true
            Thread.sleep(100)
        }
        return condition()
    }

    private companion object {
        const val GO = "d19-native-go-"
        const val GADGET = "libfrida-gadget.so"
        val STEPS = listOf("trace", "untrace", "server", "gadget")
        const val STATUS_CODE = 3 // not one of AndroidJUnitRunner's status codes (1, 0, -1, -2, -3, -4)
    }
}
