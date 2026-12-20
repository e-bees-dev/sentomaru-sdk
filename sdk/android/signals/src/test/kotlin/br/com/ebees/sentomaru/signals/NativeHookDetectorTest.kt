package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.ByteReader
import br.com.ebees.sentomaru.signals.detectors.ElfSymbols
import br.com.ebees.sentomaru.signals.detectors.NativeHookDetector
import br.com.ebees.sentomaru.signals.detectors.NativeHookSource
import br.com.ebees.sentomaru.signals.detectors.PartialRead
import br.com.ebees.sentomaru.signals.detectors.RandomAccessByteReader
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * G13 `native_hook_indicated` (catalog 1.23.0): samples of `/proc/self/maps`, of thread `comm` names and of a libc whose prologues
 * are compared with a double of `/proc/self/mem`. The libc is a small synthetic ELF built here (ELF64 and ELF32/ARM with the Thumb
 * bit), not a real one. Nothing was measured on a device or emulator.
 */
class NativeHookDetectorTest {
    private val clock = Clock.fixed(Instant.parse("2026-12-14T10:00:00Z"), ZoneOffset.UTC)
    private val context: Context = object : android.content.ContextWrapper(null) {}

    private companion object {
        const val LIBC = "/apex/com.android.runtime/lib64/bionic/libc.so"
        const val BASE = 0x7f12340000L
        const val VADDR = 0x1000L // p_vaddr of the PT_LOAD: symbol values are file offset + VADDR
        val FUNCS = listOf("open", "read", "connect", "ptrace")
        const val TEXT = 0x200

        /**
         * A minimal little-endian ELF with one PT_LOAD (offset 0 at [VADDR]), a `.dynsym` (null + one FUNC per name, 32 bytes each
         * from [TEXT]) and its `.dynstr`. ELF32 is ARM and sets the Thumb bit on every symbol value.
         */
        fun elf(is64: Boolean, names: List<String> = FUNCS): ByteArray {
            val img = ByteBuffer.allocate(0x800).order(ByteOrder.LITTLE_ENDIAN)
            val ehsize = if (is64) 64 else 52
            val phent = if (is64) 56 else 32
            val shent = if (is64) 64 else 40
            val symSize = if (is64) 24 else 16
            val strAt = 0x300
            val symAt = 0x400
            val shAt = 0x600
            img.put(0, byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), if (is64) 2 else 1, 1, 1))
            img.putShort(16, 3) // ET_DYN
            img.putShort(18, if (is64) 183 else 40) // EM_AARCH64 / EM_ARM
            if (is64) {
                img.putLong(32, ehsize.toLong()); img.putLong(40, shAt.toLong())
                img.putShort(54, phent.toShort()); img.putShort(56, 1); img.putShort(58, shent.toShort()); img.putShort(60, 3)
                // PT_LOAD
                img.putInt(ehsize, 1); img.putInt(ehsize + 4, 5); img.putLong(ehsize + 8, 0); img.putLong(ehsize + 16, VADDR)
                img.putLong(ehsize + 32, 0x800); img.putLong(ehsize + 40, 0x800)
            } else {
                img.putInt(28, ehsize); img.putInt(32, shAt)
                img.putShort(42, phent.toShort()); img.putShort(44, 1); img.putShort(46, shent.toShort()); img.putShort(48, 3)
                img.putInt(ehsize, 1); img.putInt(ehsize + 4, 0); img.putInt(ehsize + 8, VADDR.toInt()); img.putInt(ehsize + 16, 0x800)
                img.putInt(ehsize + 20, 0x800); img.putInt(ehsize + 24, 5)
            }
            // Code: distinct bytes per function.
            for (i in 0 until 4 * 32) img.put(TEXT + i, (i * 7 + 3).toByte())
            // .dynstr
            var s = strAt + 1
            val nameOff = names.map { n -> val at = s - strAt; n.toByteArray().forEachIndexed { j, b -> img.put(s + j, b) }; s += n.length + 1; at }
            val strSize = s - strAt
            // .dynsym (entry 0 is the null symbol)
            names.forEachIndexed { i, _ ->
                val b = symAt + (i + 1) * symSize
                val value = VADDR + TEXT + i * 32 + (if (is64) 0 else 1)
                if (is64) {
                    img.putInt(b, nameOff[i]); img.put(b + 4, 0x12); img.putShort(b + 6, 1); img.putLong(b + 8, value); img.putLong(b + 16, 32)
                } else {
                    img.putInt(b, nameOff[i]); img.putInt(b + 4, value.toInt()); img.putInt(b + 8, 32); img.put(b + 12, 0x12); img.putShort(b + 14, 1)
                }
            }
            val symTotal = (names.size + 1) * symSize
            // Section headers: 0 null, 1 .dynsym (link 2), 2 .dynstr
            fun sh(i: Int, type: Int, off: Int, size: Int, link: Int, entsize: Int) {
                val b = shAt + i * shent
                if (is64) {
                    img.putInt(b + 4, type); img.putLong(b + 24, off.toLong()); img.putLong(b + 32, size.toLong()); img.putInt(b + 40, link)
                    img.putLong(b + 56, entsize.toLong())
                } else {
                    img.putInt(b + 4, type); img.putInt(b + 16, off); img.putInt(b + 20, size); img.putInt(b + 24, link); img.putInt(b + 36, entsize)
                }
            }
            sh(1, 11, symAt, symTotal, 2, symSize)
            sh(2, 3, strAt, strSize, 0, 0)
            return img.array()
        }
    }

    private class Bytes(private val image: ByteArray, private val base: Long = 0) : ByteReader {
        var closed = false
        override fun read(offset: Long, length: Int): ByteArray {
            val at = offset - base
            if (at < 0 || at + length > image.size) throw IOException("unmapped")
            return image.copyOfRange(at.toInt(), at.toInt() + length)
        }
        override fun close() { closed = true }
    }

    private fun libcLine(path: String = LIBC) = "${BASE.toString(16)}-${(BASE + 0x800).toString(16)} r-xp 00000000 fd:00 1234 $path"
    private val cleanMaps = listOf(
        "7f00000000-7f00001000 r--p 00000000 fd:00 1 /system/lib64/libart.so",
        libcLine(),
        "7f00002000-7f00003000 rw-p 00000000 00:00 0 [anon:libc_malloc]",
    )
    private val cleanThreads = listOf("main", "RenderThread", "binder:1234_1", "FinalizerDaemon")

    private class Source(
        val maps: () -> List<String>,
        val threads: () -> List<String>,
        val disk: ByteArray,
        val memory: ByteArray,
        val failMemory: Boolean = false,
    ) : NativeHookSource {
        override fun mapsLines() = maps()
        override fun threadNames() = threads()
        override fun openFile(path: String): ByteReader = Bytes(disk)
        override fun openMemory(): ByteReader = if (failMemory) throw IOException("denied") else Bytes(memory, BASE)
    }

    private fun source(
        maps: List<String> = cleanMaps,
        threads: List<String> = cleanThreads,
        disk: ByteArray = elf(true),
        memory: ByteArray = disk.copyOf(),
        failMemory: Boolean = false,
    ) = Source({ maps }, { threads }, disk, memory, failMemory)

    private fun run(s: NativeHookSource) = NativeHookDetector(clock, s).detect(context)

    @Test fun aCleanProcessIsNotDetectedAndEveryCheckRan() {
        val o = run(source())
        assertEquals("native_hook_indicated", o.capabilityId)
        assertEquals("1.0.0", o.version)
        assertEquals("client_observed", o.source)
        assertEquals(SignalState.NOT_DETECTED, o.state)
        assertEquals("none", o.detail["indicators"])
        assertNull(o.detail["partial"])
    }

    @Test fun eachFridaMapArtifactIsIndicated() {
        for (path in listOf(
            "/data/local/tmp/re.frida.server/frida-agent-64.so",
            "/data/app/~~a/br.app-b/lib/arm64/libfrida-gadget.so",
            "/memfd:frida-agent-64.so (deleted)",
            "/memfd:gum-js-loop (deleted)",
            "/data/local/tmp/linjector-1 (deleted)",
            "/DATA/LOCAL/TMP/FRIDA-AGENT-32.SO",
        )) {
            val o = run(source(maps = cleanMaps + "7f10000000-7f10001000 r-xp 00000000 fd:00 9 $path"))
            assertEquals(path, SignalState.DETECTED, o.state)
            assertEquals(path, "frida_map", o.detail["indicators"])
        }
    }

    @Test fun fridaThreadsAreIndicated() {
        for (t in listOf("gum-js-loop", "pool-frida")) {
            val o = run(source(threads = cleanThreads + t))
            assertEquals(t, "frida_thread", o.detail["indicators"])
        }
    }

    @Test fun glibThreadsCountOnlyAsAPair() {
        assertEquals("none", run(source(threads = cleanThreads + "gmain")).detail["indicators"])
        assertEquals("none", run(source(threads = cleanThreads + "gdbus")).detail["indicators"])
        assertEquals("glib_thread", run(source(threads = cleanThreads + "gmain" + "gdbus")).detail["indicators"])
    }

    @Test fun aTrampolineOverAnyLibcPrologueIsIndicated() {
        val disk = elf(true)
        // arm64 "ldr x16, #8; br x16" over the first instruction of each function in turn.
        val trampoline = byteArrayOf(0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1f, 0xd6.toByte())
        for (i in FUNCS.indices) {
            val mem = disk.copyOf()
            trampoline.copyInto(mem, TEXT + i * 32)
            val o = run(source(disk = disk, memory = mem))
            assertEquals(FUNCS[i], SignalState.DETECTED, o.state)
            assertEquals(FUNCS[i], "libc_prologue", o.detail["indicators"])
        }
    }

    @Test fun aChangeAfterTheComparedBytesIsNotIndicated() {
        val disk = elf(true)
        val mem = disk.copyOf()
        mem[TEXT + NativeHookDetector.PROLOGUE_BYTES] = 0x7f // byte 16 of `open`: outside the compared prologue
        assertEquals("none", run(source(disk = disk, memory = mem)).detail["indicators"])
    }

    @Test fun elf32ArmClearsTheThumbBit() {
        val disk = elf(false)
        val code = ElfSymbols.functions(Bytes(disk), FUNCS.toSet())
        assertEquals(FUNCS, code.keys.toList())
        FUNCS.forEachIndexed { i, n -> assertEquals(n, (TEXT + i * 32).toLong(), code.getValue(n).fileOffset) }
        val mem = disk.copyOf()
        mem[TEXT + 32] = 0 // first byte of `read`
        assertEquals("libc_prologue", run(source(disk = disk, memory = mem)).detail["indicators"])
        assertEquals("none", run(source(disk = disk)).detail["indicators"])
    }

    @Test fun elf64SymbolsMapVirtualAddressesToFileOffsets() {
        val code = ElfSymbols.functions(Bytes(elf(true)), setOf("connect", "absent"))
        assertEquals(mapOf("connect" to ElfSymbols.Code((TEXT + 2 * 32).toLong(), 32)), code)
    }

    @Test fun aRealFileReaderReadsTheSameBytes() {
        val f = File.createTempFile("libc", ".so").apply { deleteOnExit(); writeBytes(elf(true)) }
        RandomAccessByteReader(f).use { r ->
            assertEquals(ElfSymbols.functions(Bytes(elf(true)), FUNCS.toSet()), ElfSymbols.functions(r, FUNCS.toSet()))
            assertThrows(IOException::class.java) { r.read(0x7f0, 64) }
        }
    }

    @Test fun aMissingSymbolLeavesThePrologueCheckPartial() {
        val disk = elf(true, names = listOf("open", "read", "connect")) // no ptrace
        val o = run(source(disk = disk))
        assertEquals(SignalState.UNKNOWN, o.state)
        assertEquals("libc_prologue", o.detail["partial"])
        // A hit on another function still stands.
        val mem = disk.copyOf().also { it[TEXT] = 0 }
        val hit = run(source(disk = disk, memory = mem))
        assertEquals(SignalState.DETECTED, hit.state)
        assertEquals("libc_prologue", hit.detail["indicators"])
    }

    @Test fun unreadableMemoryOrNoLibcIsPartialNeverClean() {
        val denied = run(source(failMemory = true))
        assertEquals(SignalState.UNKNOWN, denied.state)
        assertEquals("libc_prologue", denied.detail["partial"])
        val noLibc = run(source(maps = cleanMaps.filterNot { it.contains("libc.so") }))
        assertEquals(SignalState.UNKNOWN, noLibc.state)
        assertEquals("libc_prologue", noLibc.detail["partial"])
        val notElf = run(source(disk = ByteArray(0x800)))
        assertEquals("libc_prologue", notElf.detail["partial"])
    }

    @Test fun failedReadsArePartialAndAHitStillWins() {
        val noMaps = Source({ throw IOException("denied") }, { cleanThreads }, elf(true), elf(true))
        val o = run(noMaps)
        assertEquals(SignalState.UNKNOWN, o.state)
        assertEquals("frida_map,libc_prologue", o.detail["partial"])
        val noThreads = Source({ cleanMaps }, { throw IOException("no task list") }, elf(true), elf(true))
        assertEquals("frida_thread,glib_thread", run(noThreads).detail["partial"])
        val mixed = Source({ throw IOException("denied") }, { cleanThreads + "gum-js-loop" }, elf(true), elf(true))
        val m = run(mixed)
        assertEquals(SignalState.DETECTED, m.state)
        assertEquals("frida_thread", m.detail["indicators"])
    }

    @Test fun aMapsReadCutAtItsCapKeepsItsHits() {
        val cut = Source({ throw PartialRead(cleanMaps + "7f1-7f2 r-xp 00000000 fd:00 9 /data/local/tmp/frida-agent-64.so", "cap") },
            { cleanThreads }, elf(true), elf(true))
        val o = run(cut)
        assertEquals(SignalState.DETECTED, o.state)
        assertEquals("frida_map", o.detail["indicators"])
        val miss = run(Source({ throw PartialRead(cleanMaps, "cap") }, { cleanThreads }, elf(true), elf(true)))
        assertEquals(SignalState.UNKNOWN, miss.state)
        assertEquals("frida_map", miss.detail["partial"]) // libc was in the prefix, so its prologues were still compared
    }

    @Test fun detailCarriesOnlyFixedCodes() {
        val mem = elf(true).also { it[TEXT] = 0 }
        val o = run(source(
            maps = cleanMaps + "7f10000000-7f10001000 r-xp 00000000 fd:00 9 /data/local/tmp/frida-agent-64.so",
            threads = cleanThreads + "gum-js-loop" + "gmain" + "gdbus", memory = mem,
        ))
        assertEquals(setOf("indicators"), o.detail.keys)
        assertEquals("frida_map,frida_thread,glib_thread,libc_prologue", o.detail["indicators"])
        val allowed = SignalsCatalog.EVENT_REASON_CODES.getValue("native_hook_indicated")
        assertTrue(o.detail.getValue("indicators").split(',').all { it in allowed })
    }

    @Test fun libcMappingsPickTheExecutableLibcOnly() {
        val lines = listOf(
            "7f00000000-7f00001000 r--p 00000000 fd:00 1 $LIBC",
            libcLine(),
            "7f20000000-7f20001000 r-xp 00000000 fd:00 1 /system/lib64/libc.so.bak",
            "7f30000000-7f30001000 r-xp 00000000 fd:00 1 /system/lib64/libc++.so",
        )
        val m = NativeHookDetector.libcMappings(lines)
        assertEquals(listOf(BASE), m.map { it.start })
        assertEquals(BASE + 0x20, NativeHookDetector.addressOf(m, 0x20))
        assertNull(NativeHookDetector.addressOf(m, 0x800))
    }
}
