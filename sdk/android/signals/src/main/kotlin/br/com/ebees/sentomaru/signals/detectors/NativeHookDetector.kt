package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import br.com.ebees.sentomaru.signals.*
import java.io.Closeable
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.time.Clock

/**
 * Catalog 1.23.0 (G13, consultive, opt-in, Android only): a broad, heuristic sign that native code of this process is being
 * instrumented. It joins three Java-only reads, without the NDK:
 *  - `frida_map`: Frida artifacts among the mapped files of `/proc/self/maps` (frida-agent, frida-gadget, gum-js-loop, linjector);
 *  - `frida_thread` and `glib_thread`: thread names in `/proc/self/task/<tid>/comm`, Frida's own (gum-js-loop, pool-frida) and the
 *    glib pair an injected Frida agent starts (gmain and gdbus, counted only together because a legitimate glib user has them too);
 *  - `libc_prologue`: the first bytes of sensitive libc functions (open, read, connect, ptrace) in memory differ from the same bytes
 *    of the libc file on disk, which is what an inline hook (a trampoline or branch written over the prologue) leaves.
 * It is an indication, never a certainty: whoever controls the process controls what these reads return. Only fixed codes leave the
 * detector, never a path, thread name, address or byte.
 */
interface NativeHookSource {
    /** Lines of `/proc/self/maps`; a [PartialRead] when the read hit its cap. */
    fun mapsLines(): List<String>
    /** `comm` of every task of the process. */
    fun threadNames(): List<String>
    /** Random access to a file on disk (the libc named by `maps`). */
    fun openFile(path: String): ByteReader
    /** Random access to this process's own memory (`/proc/self/mem`), addressed by virtual address. */
    fun openMemory(): ByteReader
}

/** Positional reads; a short read is an [IOException], never a shorter array. */
interface ByteReader : Closeable {
    fun read(offset: Long, length: Int): ByteArray
}

class RandomAccessByteReader(file: File) : ByteReader {
    private val raf = RandomAccessFile(file, "r")

    override fun read(offset: Long, length: Int): ByteArray {
        if (offset < 0 || length < 0) throw IOException("bad read")
        val out = ByteArray(length)
        raf.seek(offset)
        raf.readFully(out) // EOFException (an IOException) when the file or region is shorter
        return out
    }

    override fun close() = raf.close()
}

class AndroidNativeHookSource(
    private val proc: NativeInstrumentationSource = AndroidNativeInstrumentationSource(shareMaps = true),
    private val memFile: File = File("/proc/self/mem"),
) : NativeHookSource {
    override fun mapsLines(): List<String> = proc.mapsLines()
    override fun threadNames(): List<String> = proc.threadNames()
    override fun openFile(path: String): ByteReader = RandomAccessByteReader(File(path))
    override fun openMemory(): ByteReader = RandomAccessByteReader(memFile)
}

/**
 * The few fields of an ELF file needed to find where a dynamic symbol's code lies in the file: the dynamic symbol table and the
 * PT_LOAD segments. Little-endian ELF32 and ELF64 only (every Android ABI). Reads are bounded; anything unexpected is an
 * [IOException] (a check that did not run), never a guess.
 */
internal object ElfSymbols {
    private const val SHT_DYNSYM = 11
    private const val PT_LOAD = 1
    private const val STT_FUNC = 2
    private const val EM_ARM = 40
    private const val MAX_TABLE = 4 * 1024 * 1024
    private const val MAX_HEADERS = 4_096

    /** File offset of the first instruction of each [names] found as a defined function, and the symbol size (0 when unknown). */
    data class Code(val fileOffset: Long, val size: Long)

    fun functions(file: ByteReader, names: Set<String>): Map<String, Code> {
        val ident = file.read(0, 64)
        if (ident[0] != 0x7f.toByte() || ident[1] != 'E'.code.toByte() || ident[2] != 'L'.code.toByte() || ident[3] != 'F'.code.toByte()) {
            throw IOException("not ELF")
        }
        val is64 = when (ident[4].toInt()) { 1 -> false; 2 -> true; else -> throw IOException("bad class") }
        if (ident[5].toInt() != 1) throw IOException("not little-endian")
        val h = Le(ident)
        val machine = h.u16(18)
        val phoff = if (is64) h.u64(32) else h.u32(28)
        val shoff = if (is64) h.u64(40) else h.u32(32)
        val phentsize = h.u16(if (is64) 54 else 42)
        val phnum = h.u16(if (is64) 56 else 44)
        val shentsize = h.u16(if (is64) 58 else 46)
        val shnum = h.u16(if (is64) 60 else 48)
        if (phnum !in 1..MAX_HEADERS || shnum !in 1..MAX_HEADERS) throw IOException("bad header count")
        if (phentsize < (if (is64) 56 else 32) || shentsize < (if (is64) 64 else 40)) throw IOException("bad entry size")

        val loads = ArrayList<LongArray>() // [vaddr, offset, filesz]
        val ph = Le(file.read(phoff, phentsize * phnum))
        for (i in 0 until phnum) {
            val b = i * phentsize
            if (ph.u32(b) != PT_LOAD.toLong()) continue
            loads += if (is64) longArrayOf(ph.u64(b + 16), ph.u64(b + 8), ph.u64(b + 32))
            else longArrayOf(ph.u32(b + 8), ph.u32(b + 4), ph.u32(b + 16))
        }

        val sh = Le(file.read(shoff, shentsize * shnum))
        fun section(i: Int): LongArray { // [type, offset, size, link, entsize]
            val b = i * shentsize
            return if (is64) longArrayOf(sh.u32(b + 4), sh.u64(b + 24), sh.u64(b + 32), sh.u32(b + 40), sh.u64(b + 56))
            else longArrayOf(sh.u32(b + 4), sh.u32(b + 16), sh.u32(b + 20), sh.u32(b + 24), sh.u32(b + 36))
        }
        val dynsym = (0 until shnum).map(::section).firstOrNull { it[0] == SHT_DYNSYM.toLong() } ?: throw IOException("no dynsym")
        val link = dynsym[3].toInt()
        if (link !in 0 until shnum) throw IOException("bad dynstr link")
        val dynstr = section(link)
        val symSize = if (is64) 24 else 16
        if (dynsym[4] != symSize.toLong()) throw IOException("bad symbol size")
        if (dynsym[2] > MAX_TABLE || dynstr[2] > MAX_TABLE) throw IOException("table too large")
        val syms = Le(file.read(dynsym[1], dynsym[2].toInt()))
        val strs = file.read(dynstr[1], dynstr[2].toInt())

        val out = LinkedHashMap<String, Code>()
        for (i in 0 until (dynsym[2] / symSize).toInt()) {
            val b = i * symSize
            val nameAt = syms.u32(b).toInt()
            val info = syms.u8(if (is64) b + 4 else b + 12)
            val shndx = syms.u16(if (is64) b + 6 else b + 14)
            var value = if (is64) syms.u64(b + 8) else syms.u32(b + 4)
            val size = if (is64) syms.u64(b + 16) else syms.u32(b + 8)
            if (info and 0xf != STT_FUNC || shndx == 0 || value == 0L) continue
            val name = cString(strs, nameAt) ?: continue
            if (name !in names || name in out) continue
            if (machine == EM_ARM) value = value and 1L.inv() // Thumb bit
            val load = loads.firstOrNull { value >= it[0] && value < it[0] + it[2] } ?: continue
            out[name] = Code(value - load[0] + load[1], size)
        }
        return out
    }

    private fun cString(bytes: ByteArray, at: Int): String? {
        if (at < 0 || at >= bytes.size) return null
        var end = at
        while (end < bytes.size && bytes[end] != 0.toByte()) end++
        if (end >= bytes.size) return null
        return String(bytes, at, end - at, Charsets.US_ASCII)
    }

    private class Le(private val b: ByteArray) {
        private fun at(i: Int): Long {
            if (i < 0 || i >= b.size) throw EOFException("ELF field out of range")
            return (b[i].toLong() and 0xff)
        }
        fun u8(i: Int): Int = at(i).toInt()
        fun u16(i: Int): Int = (at(i) or (at(i + 1) shl 8)).toInt()
        fun u32(i: Int): Long = at(i) or (at(i + 1) shl 8) or (at(i + 2) shl 16) or (at(i + 3) shl 24)
        fun u64(i: Int): Long {
            val v = u32(i) or (u32(i + 4) shl 32)
            if (v < 0) throw IOException("offset out of range")
            return v
        }
    }
}

class NativeHookDetector(
    private val clock: Clock = Clock.systemUTC(),
    private val source: NativeHookSource = AndroidNativeHookSource(),
) : SignalDetector {
    override val capabilityId = "native_hook_indicated"
    override val version = "1.0.0"
    override val budgetMs = 30L

    companion object {
        /** Substrings of a mapped path (lower case): Frida's agent and gadget, its JS loop and its injector's memfd. */
        val FRIDA_MAP_MARKERS = listOf("frida-agent", "frida-gadget", "gum-js-loop", "linjector")
        /** Frida's own thread names. */
        val FRIDA_THREADS = setOf("gum-js-loop", "pool-frida")
        /** glib's main-loop and D-Bus threads, which a Frida agent starts; legitimate glib users have them too, so only both together count. */
        val GLIB_THREADS = setOf("gmain", "gdbus")
        /** Sensitive libc functions whose prologue is compared with the file on disk. */
        val LIBC_FUNCTIONS = listOf("open", "read", "connect", "ptrace")
        /** Bytes compared from the first instruction: enough for the arm64 and x86 trampolines Frida and similar hook engines write. */
        const val PROLOGUE_BYTES = 16

        /** True when a mapped path carries a Frida marker. Each distinct path is lower-cased once. */
        internal fun fridaMapped(lines: List<String>): Boolean {
            val seen = HashSet<String>()
            for (line in lines) {
                val path = NativeInjectionDetector.pathOf(line) ?: continue
                if (!seen.add(path)) continue
                val l = path.lowercase()
                if (FRIDA_MAP_MARKERS.any { l.contains(it) }) return true
            }
            return false
        }

        /** One `maps` line split into the fields the prologue check needs; null when it is not a file mapping. */
        internal class Mapping(val start: Long, val end: Long, val executable: Boolean, val offset: Long, val path: String)

        internal fun mapping(line: String): Mapping? {
            val path = NativeInjectionDetector.pathOf(line) ?: return null
            if (!path.startsWith("/")) return null
            val fields = line.trim().split(' ', '\t').filter { it.isNotEmpty() }
            if (fields.size < 6) return null
            val range = fields[0].split('-')
            if (range.size != 2) return null
            val start = range[0].toLongOrNull(16) ?: return null
            val end = range[1].toLongOrNull(16) ?: return null
            val offset = fields[2].toLongOrNull(16) ?: return null
            if (end <= start || offset < 0) return null
            return Mapping(start, end, fields[1].contains('x'), offset, path)
        }

        /** The executable mappings of the first libc of [lines] (its path ends in `/libc.so`), or empty. */
        internal fun libcMappings(lines: List<String>): List<Mapping> {
            val maps = lines.mapNotNull { l -> if (l.contains("/libc.so")) mapping(l) else null }
            val path = maps.firstOrNull { it.executable && it.path.endsWith("/libc.so") }?.path ?: return emptyList()
            return maps.filter { it.path == path && it.executable }
        }

        /** Virtual address of [fileOffset] in [maps], or null when no executable mapping covers it. */
        internal fun addressOf(maps: List<Mapping>, fileOffset: Long): Long? {
            val m = maps.firstOrNull { fileOffset >= it.offset && fileOffset - it.offset < it.end - it.start } ?: return null
            return m.start + (fileOffset - m.offset)
        }
    }

    override fun detect(context: Context): SignalObservation =
        Evidence.collect(capabilityId, version, clock.instant().toString()) { e ->
            // One maps read feeds frida_map and libc_prologue. A read cut at its cap keeps its prefix: a hit there stands.
            val read: Any? = try {
                source.mapsLines()
            } catch (p: PartialRead) {
                p
            } catch (x: Exception) {
                e.notRun("frida_map", x); e.notRun("libc_prologue", x); null
            } catch (x: LinkageError) {
                e.notRun("frida_map", x); e.notRun("libc_prologue", x); null
            }
            @Suppress("UNCHECKED_CAST")
            val lines: List<String>? = when (read) { is PartialRead -> read.lines; is List<*> -> read as List<String>; else -> null }
            if (lines != null) {
                val frida = fridaMapped(lines)
                if (read is PartialRead) e.cut("frida_map", frida) else if (frida) e.found("frida_map")
            }

            val threads = e.probe("frida_thread") { source.threadNames() }
            if (threads == null) {
                e.notRun("glib_thread")
            } else {
                if (threads.any { it in FRIDA_THREADS }) e.found("frida_thread")
                if (GLIB_THREADS.all { it in threads }) e.found("glib_thread")
            }

            if (lines != null) prologues(e, lines)
        }

    /** `libc_prologue`: found when any function's first bytes in memory differ from the file; partial when none differ and one could not be compared. */
    private fun prologues(e: Evidence, lines: List<String>) {
        val libc = libcMappings(lines)
        if (libc.isEmpty()) { e.notRun("libc_prologue"); return }
        val disk = e.probe("libc_prologue") { source.openFile(libc.first().path) } ?: return
        disk.use { file ->
            val code = e.probe("libc_prologue") { ElfSymbols.functions(file, LIBC_FUNCTIONS.toSet()) } ?: return
            val memory = e.probe("libc_prologue") { source.openMemory() } ?: return
            memory.use { mem ->
                e.anyOf("libc_prologue", LIBC_FUNCTIONS) { name ->
                    val c = code[name] ?: throw IOException("symbol not found")
                    val n = if (c.size in 1 until PROLOGUE_BYTES.toLong()) c.size.toInt() else PROLOGUE_BYTES
                    val at = addressOf(libc, c.fileOffset) ?: throw IOException("not mapped")
                    !file.read(c.fileOffset, n).contentEquals(mem.read(at, n))
                }
            }
        }
    }
}
