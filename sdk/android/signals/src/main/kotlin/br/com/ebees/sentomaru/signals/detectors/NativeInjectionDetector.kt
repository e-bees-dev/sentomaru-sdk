package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import br.com.ebees.sentomaru.signals.*
import java.io.File
import java.time.Clock

/**
 * Android counterpart of the iOS `dyld_injection` (catalog 1.19.0, consultive, opt-in, Android only): native code that entered the
 * process from somewhere an installed app or the system does not put it. Java reads only: `LD_PRELOAD` of the process and the
 * mapped files of `/proc/self/maps`. A denied or missing read is a check that did not run (UNKNOWN), never a clean answer.
 *
 * Indicators: `ld_preload` (the variable is set), `foreign_lib` (a `.so` mapped from a location the shell or any app can write:
 * `/data/local/tmp`, `/sdcard`, `/storage`, `/mnt`, `/dev/shm`), `app_data_lib` (a `.so` mapped from app private data, `/data/data` or
 * `/data/user`: a dropped library, but also what some SDKs legitimately extract there) and `memfd_lib` (code mapped from an anonymous
 * `memfd` other than ART's own, or from a deleted file). Fixed codes only: never a path or library name.
 */
interface NativeInjectionSource {
    /** Lines of `/proc/self/maps`; a [PartialRead] when the read hit its cap. */
    fun mapsLines(): List<String>
    /** `LD_PRELOAD` of this process, or null when unset. */
    fun ldPreload(): String?
}

class AndroidNativeInjectionSource(
    private val maps: NativeInstrumentationSource = AndroidNativeInstrumentationSource(shareMaps = true),
    private val env: () -> String? = { System.getenv("LD_PRELOAD") },
) : NativeInjectionSource {
    override fun mapsLines(): List<String> = maps.mapsLines()
    override fun ldPreload(): String? = env()
}

class NativeInjectionDetector(
    private val clock: Clock = Clock.systemUTC(),
    private val source: NativeInjectionSource = AndroidNativeInjectionSource(),
) : SignalDetector {
    override val capabilityId = "native_injection"
    override val version = "1.0.0"
    override val budgetMs = 10L

    companion object {
        val SHARED_WRITABLE_PREFIXES = listOf("/data/local/tmp/", "/sdcard/", "/storage/", "/mnt/", "/dev/shm/")
        val APP_DATA_PREFIXES = listOf("/data/data/", "/data/user/")
        /** Anonymous regions ART itself maps; any other `memfd:` mapping counts. */
        val ART_MEMFD = listOf("memfd:jit-cache", "memfd:jit-zygote-cache", "memfd:doublemapper")

        /** The path field of a `maps` line (after address, perms, offset, dev, inode), or null. */
        internal fun pathOf(line: String): String? {
            // Same result as `line.trim().split(Regex("\\s+"), 6).getOrNull(5)`, without compiling a regex and allocating a list per line
            // (measured: the regex was most of this detector's cost). The path keeps its inner spaces; fewer than six fields is null.
            val t = line.trim()
            var i = 0
            repeat(5) {
                while (i < t.length && !isMapsSpace(t[i])) i++
                if (i >= t.length) return null // the field was the last one: no sixth field
                while (i < t.length && isMapsSpace(t[i])) i++
            }
            return if (i >= t.length) null else t.substring(i)
        }

        /** The characters of the regex class `\s`: space, tab, newline, vertical tab, form feed, carriage return. */
        private fun isMapsSpace(c: Char) = c == ' ' || c == '\t' || c == '\n' || c == '\u000B' || c == '\u000C' || c == '\r'

        /** Codes of [lines] that hit, in a stable order. */
        internal fun scan(lines: List<String>): Set<String> {
            val hit = LinkedHashSet<String>()
            for (line in lines) {
                val path = pathOf(line) ?: continue
                val isLib = path.contains(".so")
                if (isLib && SHARED_WRITABLE_PREFIXES.any { path.startsWith(it) }) hit += "foreign_lib"
                if (isLib && APP_DATA_PREFIXES.any { path.startsWith(it) }) hit += "app_data_lib"
                val anonymous = path.removePrefix("/").let { it.startsWith("memfd:") && ART_MEMFD.none { ok -> it.startsWith(ok) } }
                if (anonymous || (isLib && path.endsWith("(deleted)"))) hit += "memfd_lib"
            }
            return hit
        }
    }

    override fun detect(context: Context): SignalObservation =
        Evidence.collect(capabilityId, version, clock.instant().toString()) { e ->
            val preload = e.probe("ld_preload") { source.ldPreload().orEmpty() }
            if (preload != null && preload.isNotBlank()) e.found("ld_preload")
            val read: Any? = try {
                source.mapsLines()
            } catch (p: PartialRead) {
                p
            } catch (x: Exception) {
                e.notRun("foreign_lib", x); e.notRun("app_data_lib", x); e.notRun("memfd_lib", x); null
            } catch (x: LinkageError) {
                e.notRun("foreign_lib", x); e.notRun("app_data_lib", x); e.notRun("memfd_lib", x); null
            }
            if (read is PartialRead) {
                // A hit in the prefix stands; a miss proves nothing about the lines past the cap.
                val hit = scan(read.lines)
                if ("foreign_lib" in hit) e.found("foreign_lib") else e.notRun("foreign_lib")
                if ("app_data_lib" in hit) e.found("app_data_lib") else e.notRun("app_data_lib")
                if ("memfd_lib" in hit) e.found("memfd_lib") else e.notRun("memfd_lib")
            } else if (read is List<*>) {
                @Suppress("UNCHECKED_CAST") val hit = scan(read as List<String>)
                if ("foreign_lib" in hit) e.found("foreign_lib")
                if ("app_data_lib" in hit) e.found("app_data_lib")
                if ("memfd_lib" in hit) e.found("memfd_lib")
            }
        }
}
