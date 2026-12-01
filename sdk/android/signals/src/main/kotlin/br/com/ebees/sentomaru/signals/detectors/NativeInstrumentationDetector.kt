package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import br.com.ebees.sentomaru.signals.*
import java.io.File
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.time.Clock

/**
 * D-19 (contract `contracts/sdk/native-instrumentation-v1.md`): what the Java side can read of native instrumentation in its
 * own process, without the NDK: a ptrace tracer (`TracerPid` in `/proc/self/status`), Frida's agent or gadget among the mapped
 * files, Frida's own threads, and a listener on Frida's default port. Each read is one platform call, so a denied or missing
 * file is a check that did not run (UNKNOWN), never a clean answer.
 */
interface NativeInstrumentationSource {
    /** Lines of `/proc/self/status`. */
    fun statusLines(): List<String>
    /** Lines of `/proc/self/maps`. */
    fun mapsLines(): List<String>
    /** `comm` of every task of the process. */
    fun threadNames(): List<String>
    /** True when something accepts a TCP connection on 127.0.0.1:[NativeInstrumentationDetector.FRIDA_PORT]; false when it is refused. */
    fun fridaPortOpen(): Boolean
}

/**
 * A read that hit its line cap. [lines] is the prefix that was read (at most the cap): what is in it is real, what is past it
 * was not seen. The detector counts a hit in the prefix and treats a miss as a check that did not run, never as complete.
 */
class PartialRead(val lines: List<String>, message: String) : IOException(message)

class AndroidNativeInstrumentationSource(
    private val procRoot: File = File("/proc/self"),
    private val maxLines: Int = MAX_LINES,
    private val maxTasks: Int = MAX_TASKS,
    /** The port check. Injectable so a test of the proc readers does not depend on the loopback of the machine that runs it. */
    private val portProbe: () -> Boolean = ::connectToFridaPort,
    /**
     * Reuse one read of `maps` between this detector and `native_injection` when both run in the same collection (see [SharedMapsRead]).
     * Off by default so a test that rewrites a fake `maps` never sees a cached copy; the detectors' own default source turns it on.
     */
    private val shareMaps: Boolean = false,
    /** Clock of the shared read's window. Injectable so a test does not depend on how fast the machine that runs it is. */
    private val mapsClock: () -> Long = System::nanoTime,
) : NativeInstrumentationSource {
    /** A read cut at the cap did not see the whole file: it fails (partial -> UNKNOWN), it never counts as complete. */
    private fun lines(name: String, keepPrefix: Boolean = false): List<String> = File(procRoot, name).bufferedReader().useLines { seq ->
        val read = seq.take(maxLines + 1).toList()
        if (read.size > maxLines) {
            // `maps` of a process with many libraries can pass the cap: its prefix still holds real hits (D-19, bloco 15).
            if (keepPrefix) throw PartialRead(read.take(maxLines), "$name over $maxLines lines")
            throw IOException("$name over $maxLines lines")
        }
        read
    }

    override fun statusLines(): List<String> = lines("status")
    override fun mapsLines(): List<String> =
        if (shareMaps) SharedMapsRead.read(mapsClock) { lines("maps", keepPrefix = true) } else lines("maps", keepPrefix = true)

    override fun threadNames(): List<String> {
        val tasks = File(procRoot, "task").listFiles() ?: throw IOException("no task list")
        if (tasks.size > maxTasks) throw IOException("task list over $maxTasks")
        return tasks.mapNotNull { runCatching { File(it, "comm").readText().trim() }.getOrNull() }
    }

    override fun fridaPortOpen(): Boolean = portProbe()

    private companion object {
        const val MAX_LINES = 20_000
        const val MAX_TASKS = 1_024
    }
}

private const val CONNECT_TIMEOUT_MS = 15

/** One real connection to 127.0.0.1:[NativeInstrumentationDetector.FRIDA_PORT]. Refused = false (a complete answer); any other failure propagates (UNKNOWN). */
private fun connectToFridaPort(): Boolean = try {
    Socket().use { it.connect(InetSocketAddress("127.0.0.1", NativeInstrumentationDetector.FRIDA_PORT), CONNECT_TIMEOUT_MS); true }
} catch (_: ConnectException) {
    false // refused: nothing listens, a complete answer
}

/**
 * One read of `/proc/self/maps` for the two detectors that need it, `native_instrumentation` and `native_injection`, which run back to
 * back in one collection. Measured on a device (27/11/2026) each of them cost far more than its budget and the file is read twice;
 * the kernel builds `maps` line by line, so a second read is not free. The copy lives [TTL_NANOS] only: a later collection always reads
 * again, so a library mapped after the first read is seen by the next collection, not hidden by this one. A [PartialRead] (the cap was
 * hit) is shared too, with the same prefix; any other failure is not kept and the next caller reads again.
 */
internal object SharedMapsRead {
    const val TTL_NANOS = 50_000_000L
    private var at = 0L
    private var kept: Any? = null // List<String> or PartialRead

    @Synchronized
    fun read(now: () -> Long = System::nanoTime, load: () -> List<String>): List<String> {
        val t = now()
        val k = kept
        if (k != null && t - at in 0..TTL_NANOS) return unwrap(k)
        val fresh: Any = try { load() } catch (p: PartialRead) { p }
        kept = fresh
        at = now()
        return unwrap(fresh)
    }

    @Synchronized
    fun forget() { kept = null }

    @Suppress("UNCHECKED_CAST")
    private fun unwrap(k: Any): List<String> = if (k is PartialRead) throw k else k as List<String>
}

class NativeInstrumentationDetector(
    private val clock: Clock = Clock.systemUTC(),
    private val source: NativeInstrumentationSource = AndroidNativeInstrumentationSource(shareMaps = true),
) : SignalDetector {
    override val capabilityId = "native_instrumentation"
    override val version = "1.0.0"
    override val budgetMs = 25L

    companion object {
        const val FRIDA_PORT = 27042
        /** Substrings of a mapped file name; "frida-" alone would match unrelated libraries. */
        val FRIDA_MAP_MARKERS = listOf("frida-agent", "frida-gadget")
        /**
         * Xposed family and Substrate in the mapped files (D-19): the Xposed bridge jar, LSPosed's and EdXposed's own libraries,
         * Cydia Substrate. Matched on the file name, lower case; a hook framework can rename them (the contract says so).
         */
        val HOOK_MAP_MARKERS = listOf("xposedbridge", "liblspd", "lsposed", "edxposed", "libsubstrate")
        /** Frida's JS runtime and pool threads. glib's `gmain` and `gdbus` are not here: legitimate libraries use them. */
        val FRIDA_THREADS = setOf("gum-js-loop", "pool-frida")

        /**
         * Whether any line of [lines] carries a Frida marker and whether any carries a hook-framework marker, from one pass. The answer is
         * the one of `lines.any { it.lowercase().contains(marker) }` for each list. That old code lower-cased every line (a new string per
         * line, ~21 us a line on the A05m, ~50 ms for the 2 396 lines of its `maps`); this one lower-cases each distinct path once and
         * leaves the rest of the line alone, because the rest cannot hold a marker:
         *  - a marker has no whitespace, so it lies inside one whitespace-delimited token, never across two; and
         *  - the first five fields of a `maps` line (address, permissions, offset, device, inode) are made of [PREFIX_SAFE] characters only,
         *    and every marker has a character outside that set, so no marker fits in them.
         * A line whose prefix has any other character (a non-`maps` line, a stray byte) takes the old whole-line path, so the answer is
         * the same on every input, not only on real ones. No cache between calls: the set of paths lives for one call.
         */
        internal fun mapMarkers(lines: List<String>): Pair<Boolean, Boolean> {
            var frida = false
            var hook = false
            val checked = HashSet<String>()
            fun test(text: String) {
                val l = text.lowercase()
                if (!frida && FRIDA_MAP_MARKERS.any { l.contains(it) }) frida = true
                if (!hook && HOOK_MAP_MARKERS.any { l.contains(it) }) hook = true
            }
            for (line in lines) {
                val start = if (PREFIX_FAST) pathStart(line) else NOT_MAPS
                when {
                    start == NOT_MAPS -> test(line)
                    start < 0 -> Unit // five fields at most and nothing else: no path, and the prefix cannot hold a marker
                    else -> { val path = line.substring(start); if (checked.add(path)) test(path) }
                }
                if (frida && hook) break
            }
            return frida to hook
        }

        /** Characters of the first five `maps` fields (hex, `-`, `:`, `rwxsp`, digits) and the blanks between them. No marker can be made of them. */
        private const val PREFIX_SAFE = "0123456789abcdefABCDEF-:rwxspRWXSP \t"
        /** [PREFIX_SAFE] as a table by character code: one array read per character instead of a `String.indexOf` call (measured 27/11: that call was most of the scan). */
        private val SAFE_TABLE = BooleanArray(128).also { t -> for (c in PREFIX_SAFE) t[c.code] = true }
        private const val NOT_MAPS = Int.MIN_VALUE

        /** True while every marker is non-empty and has a character outside [PREFIX_SAFE]; if a marker is ever added that does not, the old path is used. */
        private val PREFIX_FAST = (FRIDA_MAP_MARKERS + HOOK_MAP_MARKERS).all { m -> m.isNotEmpty() && m.any { PREFIX_SAFE.indexOf(it) < 0 } }

        /**
         * Index where the sixth field (the path) starts, -1 when the line has no sixth field and its prefix is all [PREFIX_SAFE], or
         * [NOT_MAPS] when a character of the first five fields is not safe (the line is not tested as a `maps` line).
         */
        private fun pathStart(line: String): Int {
            var i = 0
            val n = line.length
            repeat(5) {
                while (i < n && (line[i] == ' ' || line[i] == '\t')) i++
                val fieldStart = i
                while (i < n && line[i] != ' ' && line[i] != '\t') {
                    val code = line[i].code
                    if (code >= 128 || !SAFE_TABLE[code]) return NOT_MAPS
                    i++
                }
                if (i == fieldStart) return -1 // ran out of line before this field: fewer than five fields, nothing past the prefix
            }
            while (i < n && (line[i] == ' ' || line[i] == '\t')) i++
            return if (i >= n) -1 else i
        }
    }

    override fun detect(context: Context): SignalObservation =
        Evidence.collect(capabilityId, version, clock.instant().toString()) { e ->
            val status = e.probe("tracer_pid") { source.statusLines() }
            if (status != null) {
                val pid = status.firstOrNull { it.startsWith("TracerPid:") }?.substringAfter(':')?.trim()?.toIntOrNull()
                when {
                    pid == null || pid < 0 -> e.notRun("tracer_pid")
                    pid > 0 -> e.found("tracer_attached")
                }
            }
            // One read feeds both map checks. A read cut at its cap (PartialRead) keeps its prefix: a hit there stands, a miss is partial.
            val read: Any? = try {
                source.mapsLines()
            } catch (p: PartialRead) {
                p
            } catch (x: Exception) {
                e.notRun("frida_map", x); e.notRun("hook_map", x); null
            } catch (x: LinkageError) {
                e.notRun("frida_map", x); e.notRun("hook_map", x); null
            }
            if (read is PartialRead) {
                val (frida, hook) = mapMarkers(read.lines)
                e.cut("frida_map", frida)
                e.cut("hook_map", hook)
            } else if (read is List<*>) {
                @Suppress("UNCHECKED_CAST") val maps = read as List<String>
                val (frida, hook) = mapMarkers(maps)
                if (frida) e.found("frida_map")
                if (hook) e.found("hook_map")
            }
            val threads = e.probe("frida_thread") { source.threadNames() }
            if (threads != null && threads.any { it in FRIDA_THREADS }) e.found("frida_thread")
            e.check("frida_port") { source.fridaPortOpen() }
        }
}
