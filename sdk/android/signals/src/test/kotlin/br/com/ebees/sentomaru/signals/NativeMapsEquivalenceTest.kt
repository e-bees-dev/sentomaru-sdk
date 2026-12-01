package br.com.ebees.sentomaru.signals

import br.com.ebees.sentomaru.signals.detectors.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Random

/**
 * Equivalence of the optimised `maps` handling (27/11/2026) with the code it replaced: the reference functions below are the
 * previous implementations, copied verbatim, and every case (hand-written edge cases and seeded random lines) must give the same
 * answer from the new code. Logic only; nothing here measures a device.
 */
class NativeMapsEquivalenceTest {
    // ---- the previous implementations, frozen ----
    private fun refPathOf(line: String): String? = line.trim().split(Regex("\\s+"), 6).getOrNull(5)

    private fun refHits(lines: List<String>, markers: List<String>) = lines.any { line -> val l = line.lowercase(); markers.any { l.contains(it) } }

    private fun refScan(lines: List<String>): Set<String> {
        val hit = LinkedHashSet<String>()
        for (line in lines) {
            val path = refPathOf(line) ?: continue
            val isLib = path.contains(".so")
            if (isLib && NativeInjectionDetector.SHARED_WRITABLE_PREFIXES.any { path.startsWith(it) }) hit += "foreign_lib"
            if (isLib && NativeInjectionDetector.APP_DATA_PREFIXES.any { path.startsWith(it) }) hit += "app_data_lib"
            val anonymous = path.removePrefix("/").let { it.startsWith("memfd:") && NativeInjectionDetector.ART_MEMFD.none { ok -> it.startsWith(ok) } }
            if (anonymous || (isLib && path.endsWith("(deleted)"))) hit += "memfd_lib"
        }
        return hit
    }

    private val edgeLines = listOf(
        "", " ", "\t", "a", "a b c d e", "a b c d e f", "a b c d e   f g", "  a b c d e f  ", "a\tb\tc\td\te\tf", "a b c d e\tf g\th",
        "7f00-7f01 r-xp 00000000 fd:00 1234                /data/local/tmp/libx.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /sdcard/Download/libx.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /storage/emulated/0/a.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /mnt/x/a.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /dev/shm/a.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /data/data/br.com.x/files/libx.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /data/user/0/br.com.x/libx.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /data/app/~~a==/br.com.x-b==/lib/arm64/libx.so",
        "7f00-7f01 rw-s 00000000 00:01 77 /memfd:jit-cache (deleted)", "7f00-7f01 rw-s 00000000 00:01 77 /memfd:jit-zygote-cache (deleted)",
        "7f00-7f01 rw-s 00000000 00:01 77 /memfd:doublemapper (deleted)", "7f00-7f01 rw-s 00000000 00:01 77 /memfd:frida-agent (deleted)",
        "7f00-7f01 rw-s 00000000 00:01 77 memfd:x", "7f00-7f01 r-xp 00000000 fd:00 1234 /system/lib64/libc.so (deleted)",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /data/local/tmp/re-frida/frida-agent-64.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /x/FRIDA-GADGET.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /x/XposedBridge.jar", "7f00-7f01 r-xp 00000000 fd:00 1234 /x/libLSPD.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /x/EdXposed.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /x/libsubstrate.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /x/frida.so", "7f00-7f01 r-xp 00000000 fd:00 1234 /x/FRİDA-AGENT.so",
        "7f00-7f01 r-xp 00000000 fd:00 1234 /x/path with  spaces/lib y.so", "7f00-7f01 r--p 00000000 fd:00 1234", "7f00-7f01 r--p 00000000 00:00 0 [anon:scudo:primary]",
        "7f00-7f01 r--p 00000000 00:00 0 [stack]", "7f00-7f01 r-xp 00000000 fd:00 1234 /data/local/tmp/nbsp.so", "  7f00-7f01 r-xp 0 0 0 /sdcard/x.so  ",
        "7f00-7f01\u000Br-xp 0 0 0 /sdcard/vt.so", "7f00-7f01\u000Cr-xp 0 0 0 /sdcard/ff.so", "7f00-7f01\r\nr-xp 0 0 0 /sdcard/crlf.so",
        // 27/11: a scan that does not lower-case every line must still answer like the old one. Upper and mixed case in the path:
        "7f00-7f01 r-xp 0 0 0 /x/FRIDA-AGENT-64.so", "7f00-7f01 r-xp 0 0 0 /x/Frida-Gadget.so", "7f00-7f01 r-xp 0 0 0 /x/LSPosed.apk", "7f00-7f01 r-xp 0 0 0 /X/EDXPOSED.JAR",
        "7f00-7f01 r-xp 0 0 0 /x/LibSubstrate.so", "7f00-7f01 r-xp 0 0 0 /x/XPOSEDBRIDGE.jar", "7f00-7f01 r-xp 0 0 0 /x/LIBLSPD.SO",
        // a line with no path (anonymous mapping), with a marker only in a non-path field, and with a marker alone on the line:
        "7f00-7f01 rw-p 00000000 00:00 0", "frida-agent", "FRIDA-AGENT", "lsposed", "a frida-agent b", "frida-agent b c d e", "7f00 frida-gadget 0 0 0",
        // markers at the very start and end of the line, cut markers and near misses:
        "frida-agent-x", "x-frida-agent", "frida-agen", "rida-agent", "frida_agent", "frida-gadgets", "lspd", "liblsp", "xposedbridg", "substrate", "libsubstrat",
        // non-ASCII lines: the old code lower-cased them with the root locale; ASCII markers must still be found in them, and look-alikes must not match
        "7f00-7f01 r-xp 0 0 0 /x/é/frida-agent.so", "7f00-7f01 r-xp 0 0 0 /x/ü/LSPOSED.apk", "7f00-7f01 r-xp 0 0 0 /x/FRİDA-AGENT.so", "7f00-7f01 r-xp 0 0 0 /x/frida-agent\u0130.so",
        "7f00-7f01 r-xp 0 0 0 /x/\u017Fsposed.so", "7f00-7f01 r-xp 0 0 0 /x/l\u017Fposed.so", "7f00-7f01 r-xp 0 0 0 /x/lsposed\u212A.so", "7f00-7f01 r-xp 0 0 0 /x/\u0131ibsubstrate.so",
        "7f00-7f01 r-xp 0 0 0 /x/fr\u0131da-agent.so", "7f00-7f01 r-xp 0 0 0 /x/\uD83D\uDE00frida-gadget.so",
    )

    @Test fun pathOfMatchesThePreviousRegexOnEdgeLines() {
        for (line in edgeLines) assertEquals("path of <$line>", refPathOf(line), NativeInjectionDetector.pathOf(line))
    }

    @Test fun scanMatchesThePreviousScanOnEdgeLinesAlone_AndTogether() {
        for (line in edgeLines) assertEquals("scan of <$line>", refScan(listOf(line)), NativeInjectionDetector.scan(listOf(line)))
        assertEquals(refScan(edgeLines), NativeInjectionDetector.scan(edgeLines))
        assertEquals(refScan(emptyList()), NativeInjectionDetector.scan(emptyList()))
    }

    @Test fun mapMarkersMatchesTheTwoPreviousHitsChecks() {
        fun check(lines: List<String>) = assertEquals(
            "markers of $lines",
            refHits(lines, NativeInstrumentationDetector.FRIDA_MAP_MARKERS) to refHits(lines, NativeInstrumentationDetector.HOOK_MAP_MARKERS),
            NativeInstrumentationDetector.mapMarkers(lines),
        )
        for (line in edgeLines) check(listOf(line))
        check(edgeLines)
        check(emptyList())
        // the two markers on different lines, only one kind, and both on one line
        check(listOf("a frida-agent b", "c d"))
        check(listOf("a lsposed b", "c d"))
        check(listOf("/x/frida-gadget lsposed.so"))
    }

    @Test fun randomLinesGiveTheSameAnswersAsThePreviousCode() {
        val rnd = Random(20261127)
        val pieces = listOf(" ", "  ", "\t", "\u000B", "\u000C", " ", "a", "7f00-7f01", "r-xp", "0", "fd:00", "/data/local/tmp/", "/sdcard/", "/data/data/", "/data/user/0/",
            "/memfd:", "memfd:jit-cache", "memfd:x", "lib.so", "x.so", ".so", " (deleted)", "(deleted)", "frida-agent", "FRIDA-GADGET", "Xposed", "XposedBridge", "lsposed",
            "libsubstrate", "EdXposed", "liblspd", "İ", "K", "é", "\u017F", "\u0131", "\u212A", "\uD83D\uDE00", "/system/", "[anon:x]", "/")
        repeat(3000) {
            val line = buildString { repeat(rnd.nextInt(14)) { append(pieces[rnd.nextInt(pieces.size)]) } }
            assertEquals("path of <$line>", refPathOf(line), NativeInjectionDetector.pathOf(line))
            assertEquals("scan of <$line>", refScan(listOf(line)), NativeInjectionDetector.scan(listOf(line)))
            assertEquals(
                "markers of <$line>",
                refHits(listOf(line), NativeInstrumentationDetector.FRIDA_MAP_MARKERS) to refHits(listOf(line), NativeInstrumentationDetector.HOOK_MAP_MARKERS),
                NativeInstrumentationDetector.mapMarkers(listOf(line)),
            )
        }
        // whole files, not only single lines
        repeat(200) {
            val lines = List(rnd.nextInt(60)) { buildString { repeat(rnd.nextInt(10)) { append(pieces[rnd.nextInt(pieces.size)]) } } }
            assertEquals(refScan(lines), NativeInjectionDetector.scan(lines))
            assertEquals(
                refHits(lines, NativeInstrumentationDetector.FRIDA_MAP_MARKERS) to refHits(lines, NativeInstrumentationDetector.HOOK_MAP_MARKERS),
                NativeInstrumentationDetector.mapMarkers(lines),
            )
        }
    }

    @Test fun realShapedMapsLinesGiveTheSameAnswersAsThePreviousCode() {
        // The fast path is the one real `maps` lines take (a clean five-field prefix, then a path): fuzz that shape on its own, many files.
        val rnd = Random(27112026)
        val words = listOf("lib", "frida", "-agent", "-gadget", "xposed", "bridge", "lspd", "lsposed", "edxposed", "substrate", "FRIDA", "LSPosed", "EDXPOSED", "Substrate",
            "/", "/system/", "/data/local/tmp/", "x", "a.so", ".so", " ", "  ", "-", "_", "(deleted)", "[anon:", "]", "\u0130", "\u017F", "\u0131", "\u212A", "é")
        val perms = listOf("r-xp", "r--p", "rw-p", "rwxp", "r--s", "---p", "rw-s")
        repeat(300) {
            val lines = List(rnd.nextInt(80)) {
                val addr = "%08x-%08x".format(rnd.nextInt(), rnd.nextInt())
                val blank = if (rnd.nextBoolean()) " " else "\t"
                val pad = " ".repeat(1 + rnd.nextInt(18))
                val path = if (rnd.nextInt(5) == 0) "" else buildString { repeat(1 + rnd.nextInt(7)) { append(words[rnd.nextInt(words.size)]) } }
                "$addr$blank${perms[rnd.nextInt(perms.size)]} %08x %02x:%02x ${rnd.nextInt(99999)}$pad$path".format(rnd.nextInt(), rnd.nextInt(256), rnd.nextInt(256))
            }
            assertEquals(
                refHits(lines, NativeInstrumentationDetector.FRIDA_MAP_MARKERS) to refHits(lines, NativeInstrumentationDetector.HOOK_MAP_MARKERS),
                NativeInstrumentationDetector.mapMarkers(lines),
            )
        }
    }

    @Test fun theMarkersKeepTheShapeTheFastScanAssumes() {
        // The fast scan skips the first five fields of a `maps` line because no marker fits in hex, `-`, `:`, `rwxsp`, digits and blanks, and it
        // tests a path once. Both hold while every marker has no whitespace and has a character outside that alphabet; keep it checked.
        val safe = "0123456789abcdefABCDEF-:rwxspRWXSP \t"
        for (m in NativeInstrumentationDetector.FRIDA_MAP_MARKERS + NativeInstrumentationDetector.HOOK_MAP_MARKERS) {
            assertTrue(m, m.isNotEmpty() && m.none { it.isWhitespace() } && m.any { safe.indexOf(it) < 0 })
        }
    }

    // ---- the shared read ----

    private fun lines(vararg l: String) = l.toList()

    @Test fun aSecondReadInsideTheWindowReusesTheFirstAndALaterOneReadsAgain() {
        SharedMapsRead.forget()
        var clock = 1_000_000_000L
        var loads = 0
        val load = { loads++; lines("a $loads") }
        val first = SharedMapsRead.read({ clock }, load)
        clock += SharedMapsRead.TTL_NANOS / 2
        val second = SharedMapsRead.read({ clock }, load)
        assertEquals(1, loads)
        assertSame(first, second)
        clock += SharedMapsRead.TTL_NANOS * 2
        val third = SharedMapsRead.read({ clock }, load)
        assertEquals(2, loads)
        assertEquals(lines("a 2"), third)
        SharedMapsRead.forget()
    }

    @Test fun aClockThatGoesBackwardsNeverServesACopy() {
        SharedMapsRead.forget()
        var loads = 0
        SharedMapsRead.read({ 5_000_000_000L }) { loads++; lines("x") }
        SharedMapsRead.read({ 1_000L }) { loads++; lines("x") }
        assertEquals(2, loads)
        SharedMapsRead.forget()
    }

    @Test fun aPartialReadIsSharedWithItsPrefixAndOtherFailuresAreNot() {
        SharedMapsRead.forget()
        val clock = { 10_000_000_000L }
        var loads = 0
        val cut = { loads++; throw PartialRead(lines("p1", "p2"), "over") }
        for (i in 1..2) {
            try { SharedMapsRead.read(clock, cut); fail("expected PartialRead") } catch (p: PartialRead) { assertEquals(lines("p1", "p2"), p.lines) }
        }
        assertEquals(1, loads)
        SharedMapsRead.forget()
        var failures = 0
        val broken = { failures++; throw java.io.IOException("denied") }
        for (i in 1..2) {
            try { SharedMapsRead.read(clock, broken); fail("expected IOException") } catch (_: java.io.IOException) { }
        }
        assertEquals(2, failures)
        SharedMapsRead.forget()
    }

    @Test fun theDefaultSourcesShareOneReadButASourceWithoutTheFlagNeverDoes() {
        SharedMapsRead.forget()
        val dir = Files.createTempDirectory("proc").toFile()
        val maps = File(dir, "maps")
        maps.writeText("7f00-7f01 r-xp 0 0 0 /data/local/tmp/a.so\n")
        File(dir, "status").writeText("TracerPid:\t0\n")
        File(dir, "task").mkdir()
        val plain = AndroidNativeInstrumentationSource(procRoot = dir, portProbe = { false })
        assertEquals(1, plain.mapsLines().size)
        maps.writeText("7f00-7f01 r-xp 0 0 0 /data/local/tmp/a.so\n7f00-7f02 r-xp 0 0 0 /sdcard/b.so\n")
        assertEquals("without the flag every call reads the file", 2, plain.mapsLines().size)
        var now = 0L // controlled clock: a slow runner cannot expire the window between two calls
        val shared = AndroidNativeInstrumentationSource(procRoot = dir, portProbe = { false }, shareMaps = true, mapsClock = { now })
        assertEquals(2, shared.mapsLines().size)
        maps.writeText("7f00-7f01 r-xp 0 0 0 /x/c.so\n")
        assertEquals("inside the window the shared read is reused", 2, shared.mapsLines().size)
        now = SharedMapsRead.TTL_NANOS
        assertEquals("at the edge of the window it is still reused", 2, shared.mapsLines().size)
        now = SharedMapsRead.TTL_NANOS + 1
        assertEquals("past the window it reads again", 1, shared.mapsLines().size)
        SharedMapsRead.forget()
        assertTrue(dir.deleteRecursively())
    }
}
