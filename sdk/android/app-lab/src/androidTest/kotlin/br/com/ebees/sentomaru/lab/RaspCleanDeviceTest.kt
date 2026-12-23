package br.com.ebees.sentomaru.lab

import android.os.Bundle
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.signals.SignalDetector
import br.com.ebees.sentomaru.signals.SignalsCollector
import br.com.ebees.sentomaru.signals.detectors.AndroidNativeInjectionSource
import br.com.ebees.sentomaru.signals.detectors.AndroidNativeInstrumentationSource
import br.com.ebees.sentomaru.signals.detectors.NativeInjectionDetector
import br.com.ebees.sentomaru.signals.detectors.NativeInstrumentationDetector
import br.com.ebees.sentomaru.signals.detectors.PartialRead
import org.junit.Test
import org.junit.runner.RunWith

/**
 * LAB ONLY. Clean-device false-positive run of the D-05 detectors and `native_instrumentation`: collects the six D-05
 * capabilities plus `native_instrumentation` N times in the process of this app and reports, per run and capability, the
 * state and the fixed `indicators` / `partial` codes, and the cost of the whole collection in microseconds. Nothing else is
 * read or reported (the detectors never carry a path, package, thread name, pid or address).
 *
 * `am instrument -w -r -e class br.com.ebees.sentomaru.lab.RaspCleanDeviceTest -e sentomaruLine <label> [-e sentomaruN 100]
 *  [-e sentomaruGapMs 200] [-e sentomaruDeadlineMs 1000] <test package>/androidx.test.runner.AndroidJUnitRunner`
 *
 * The app lab declares `signals-rasp` (the root-manager `<queries>`), so `root_artifacts` runs; a build without it would give
 * UNKNOWN `partial=root_package`, never NOT_DETECTED. Without `sentomaruLine` the test returns early
 * (guard clause, no Assume), so `connectedDebugAndroidTest` stays green. Evaluate the output with
 * `verification/rasp_clean_evaluate.py`.
 */
@RunWith(AndroidJUnit4::class)
class RaspCleanDeviceTest {
    @Test
    fun measure() {
        val args = InstrumentationRegistry.getArguments()
        val line = args.getString("sentomaruLine") ?: return // not a driver invocation
        require(LINE.matches(line)) { "line must match ${LINE.pattern}" }
        val n = (args.getString("sentomaruN") ?: "100").toInt()
        require(n in 1..500) { "N must be 1..500" }
        val gapMs = (args.getString("sentomaruGapMs") ?: "200").toLong()
        require(gapMs in 0..5_000) { "gap out of range" }
        // Optional measuring deadline (ms): the default is the production-like sum of the budgets, which a slow device overruns.
        val deadlineArg = args.getString("sentomaruDeadlineMs")?.toLong()
        require(deadlineArg == null || deadlineArg in 1..5_000) { "deadline out of range" }
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        // #849: with a deadline the instrumentation detector goes first (the collector keeps the order it is given).
        val detectors = SignalsCollector.instrumentationDetectors() + SignalsCollector.defaultDetectors() + SignalsCollector.raspDetectors() +
            SignalsCollector.injectionDetectors() + SignalsCollector.bootDetectors()
        val collector = SignalsCollector(
            detectors = detectors,
            deadlineMs = deadlineArg ?: (SignalsCollector.RASP_DEADLINE_MS + SignalsCollector.INSTRUMENTATION_BUDGET_MS +
                SignalsCollector.INJECTION_BUDGET_MS + SignalsCollector.BOOT_BUDGET_MS),
        )
        val out = Bundle().apply { putString("sentomaru.line", line); putString("sentomaru.n", n.toString()) }
        for (i in 1..n) {
            val t0 = SystemClock.elapsedRealtimeNanos()
            val snapshot = collector.snapshot(context)
            val micros = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000L
            val run = i.toString().padStart(3, '0')
            out.putString("sentomaru.cost.$run", micros.toString())
            for (o in snapshot.observations) {
                out.putString("sentomaru.run.$run.${o.capabilityId}", "${o.state.name}|${o.detail["indicators"] ?: "-"}|${o.detail["partial"] ?: o.detail["timeout"]?.let { "timeout_$it" } ?: "-"}")
            }
            if (gapMs > 0 && i < n) Thread.sleep(gapMs)
        }
        // Optional (`-e sentomaruPerDetector 1`): the cost of each detector alone, n times each, off the collector's deadline, so the total
        // above can be split. Only the capability id and microseconds are written; the result of detect() is discarded.
        // The detectors share one read of `maps` for 50 ms (SharedMapsRead), so a loop of back-to-back calls would time a cached copy: wait
        // longer than that window (`sentomaruDetectorGapMs`, default 60) before every call so each one reads for real.
        val detectorGapMs = (args.getString("sentomaruDetectorGapMs") ?: "60").toLong()
        require(detectorGapMs in 0..2_000) { "detector gap out of range" }
        // Warm-up (`sentomaruWarmup`, default 0): untimed calls before each series, so that a run without the pause (gap 0) is not measured on a
        // cold CPU. The two `maps` detectors are timed through unshared instances (`isolated`), so no gap is needed to avoid a cached copy.
        val warmup = (args.getString("sentomaruWarmup") ?: "0").toInt()
        require(warmup in 0..500) { "warmup out of range" }
        if (args.getString("sentomaruPerDetector") == "1") {
            for (d0 in detectors) {
                val d = isolated(d0)
                repeat(warmup) { d.detect(context) }
                for (i in 1..n) {
                    if (detectorGapMs > 0) Thread.sleep(detectorGapMs)
                    val t0 = SystemClock.elapsedRealtimeNanos()
                    d.detect(context)
                    val micros = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000L
                    out.putString("sentomaru.det.${d.capabilityId}.${i.toString().padStart(3, '0')}", micros.toString())
                }
            }
        }
        if (args.getString("sentomaruParts") == "1") timeParts(out, context, n, detectorGapMs, warmup)
        InstrumentationRegistry.getInstrumentation().sendStatus(STATUS_CODE, out)
    }

    /** The two detectors that read `maps` get a source that does not share its read; the others are returned as they are. */
    private fun isolated(d: SignalDetector): SignalDetector = when (d.capabilityId) {
        "native_instrumentation" -> NativeInstrumentationDetector(source = AndroidNativeInstrumentationSource())
        "native_injection" -> NativeInjectionDetector(source = AndroidNativeInjectionSource(maps = AndroidNativeInstrumentationSource()))
        else -> d
    }

    /**
     * Lab only (`-e sentomaruParts 1`): what `native_instrumentation` does, each part timed alone, n times, after `warmup` untimed calls: the
     * four reads through the public source, the OLD marker scan over `maps` (a copy of the former one-pass `lowercase()` and `contains`, kept as a reference; the detector no longer runs it; run on
     * lines read once outside the timing, because the detector's own function is internal) and `detect_total`, the whole detector through an
     * unshared source. What `detect_total` has beyond the parts is the rest of the collector's work (`Evidence`, tracer parse), by difference.
     */
    private fun timeParts(out: Bundle, context: android.content.Context, n: Int, gapMs: Long, warmup: Int) {
        val source = AndroidNativeInstrumentationSource()
        val mapLines: List<String> = try { source.mapsLines() } catch (p: PartialRead) { p.lines } catch (_: Exception) { emptyList() }
        val detector = NativeInstrumentationDetector(source = AndroidNativeInstrumentationSource())
        val reads: List<Pair<String, () -> Any?>> = listOf(
            "status_read" to { source.statusLines() },
            "maps_read" to { source.mapsLines() },
            "thread_comm" to { source.threadNames() },
            "frida_port" to { source.fridaPortOpen() },
            "scan_lowercase_old" to {
                var frida = false
                var hook = false
                for (line in mapLines) {
                    val l = line.lowercase()
                    if (!frida && NativeInstrumentationDetector.FRIDA_MAP_MARKERS.any { l.contains(it) }) frida = true
                    if (!hook && NativeInstrumentationDetector.HOOK_MAP_MARKERS.any { l.contains(it) }) hook = true
                    if (frida && hook) break
                }
                frida to hook
            },
            "detect_total" to { detector.detect(context) },
        )
        out.putString("sentomaru.count.maps_lines", mapLines.size.toString()) // how many lines the scan ran over (a count, no content)
        for ((name, read) in reads) {
            repeat(warmup) { try { read() } catch (_: Exception) { } catch (_: LinkageError) { } }
            for (i in 1..n) {
                if (gapMs > 0) Thread.sleep(gapMs)
                val t0 = SystemClock.elapsedRealtimeNanos()
                try { read() } catch (_: Exception) { } catch (_: LinkageError) { } // an UNKNOWN read still costs time; only the time is kept
                val micros = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000L
                out.putString("sentomaru.part.$name.${i.toString().padStart(3, '0')}", micros.toString())
            }
        }
    }

    private companion object {
        val LINE = Regex("[a-z0-9-]{1,32}")
        const val STATUS_CODE = 7
    }
}
