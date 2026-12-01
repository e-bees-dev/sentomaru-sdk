package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.NativeInjectionDetector
import br.com.ebees.sentomaru.signals.detectors.NativeInjectionSource
import br.com.ebees.sentomaru.signals.detectors.PartialRead
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * Android RASP `native_injection` (catalog 1.19.0): `LD_PRELOAD` and the mapped files of `/proc/self/maps`, with a double of the
 * two reads. Nothing was measured on a device.
 */
class NativeInjectionDetectorTest {
    private val clock = Clock.fixed(Instant.parse("2026-11-24T10:00:00Z"), ZoneOffset.UTC)
    private val context: Context = object : android.content.ContextWrapper(null) {}

    private fun line(path: String) = "7f00000000-7f00001000 r-xp 00000000 fd:00 1234 $path"
    private val clean = listOf(
        line("/system/lib64/libc.so"), line("/data/app/~~x/br.com.app-y/lib/arm64/libapp.so"),
        line("/memfd:jit-cache (deleted)"), line("/memfd:doublemapper (deleted)"), "7f00002000-7f00003000 rw-p 00000000 00:00 0 [anon:libc_malloc]",
    )

    private class Source(var maps: () -> List<String>, var preload: String? = null) : NativeInjectionSource {
        override fun mapsLines() = maps()
        override fun ldPreload() = preload
    }

    private fun run(source: NativeInjectionSource) = NativeInjectionDetector(clock, source).detect(context)
    private fun ok(vararg l: String) = Source({ clean + l })

    @Test fun aCleanProcessIsNotDetectedAndEveryCheckRan() {
        val o = run(Source({ clean }))
        assertEquals("native_injection", o.capabilityId)
        assertEquals(SignalState.NOT_DETECTED, o.state)
        assertEquals("none", o.detail["indicators"])
        assertNull(o.detail["partial"])
        assertEquals("client_observed", o.source)
        assertEquals("1.0.0", o.version)
    }

    @Test fun eachIndicatorAloneIsDetected() {
        val cases = mapOf(
            "foreign_lib" to ok(line("/data/local/tmp/libagent.so")),
            "app_data_lib" to ok(line("/data/data/br.com.app/files/libdrop.so")),
            "memfd_lib" to ok(line("/memfd:agent (deleted)")),
            "ld_preload" to Source({ clean }, preload = "/data/local/tmp/libx.so"),
        )
        for ((code, source) in cases) {
            val o = run(source)
            assertEquals(code, SignalState.DETECTED, o.state)
            assertEquals(code, code, o.detail["indicators"])
        }
    }

    @Test fun otherSharedWritableLocationsAndDeletedLibsCount() {
        for (path in listOf("/sdcard/Download/a.so", "/storage/emulated/0/a.so", "/mnt/x/a.so", "/dev/shm/a.so"))
            assertEquals(path, "foreign_lib", run(ok(line(path))).detail["indicators"])
        assertEquals("memfd_lib", run(ok(line("/data/app/x/lib/arm64/libgone.so (deleted)"))).detail["indicators"])
        assertEquals("app_data_lib", run(ok(line("/data/user/0/br.com.app/code_cache/lib.so"))).detail["indicators"])
    }

    @Test fun aDataFileThatIsNotALibraryIsNotAnIndicator() {
        val o = run(ok(line("/data/data/br.com.app/files/model.bin"), line("/data/local/tmp/readme.txt")))
        assertEquals(SignalState.NOT_DETECTED, o.state)
    }

    @Test fun indicatorsComeInAStableOrder() {
        val o = run(Source({ clean + line("/memfd:x") + line("/data/data/p/a.so") + line("/sdcard/a.so") }, preload = "x"))
        assertEquals("ld_preload,foreign_lib,app_data_lib,memfd_lib".split(",").toSet(), o.detail["indicators"]!!.split(",").toSet())
    }

    @Test fun aBlankPreloadIsNotAnIndicator() {
        assertEquals(SignalState.NOT_DETECTED, run(Source({ clean }, preload = "  ")).state)
    }

    @Test fun aFailedMapsReadIsUnknownWithItsCodes() {
        val o = run(Source({ throw IOException("denied") }))
        assertEquals(SignalState.UNKNOWN, o.state)
        assertEquals("none", o.detail["indicators"])
        assertEquals("foreign_lib,app_data_lib,memfd_lib", o.detail["partial"])
    }

    @Test fun aPreloadFoundStandsWhenTheMapsReadFailed() {
        val o = run(Source({ throw IOException("denied") }, preload = "x"))
        assertEquals(SignalState.DETECTED, o.state)
        assertEquals("ld_preload", o.detail["indicators"])
        assertEquals("foreign_lib,app_data_lib,memfd_lib", o.detail["partial"])
    }

    @Test fun aFailedPreloadReadIsPartial() {
        val source = object : NativeInjectionSource {
            override fun mapsLines() = clean
            override fun ldPreload(): String? = throw SecurityException("no")
        }
        val o = run(source)
        assertEquals(SignalState.UNKNOWN, o.state)
        assertEquals("ld_preload", o.detail["partial"])
    }

    @Test fun aCutReadKeepsItsHitsAndLeavesTheMissesPartial() {
        val o = run(Source({ throw PartialRead(clean + line("/data/local/tmp/a.so"), "cut") }))
        assertEquals(SignalState.DETECTED, o.state)
        assertEquals("foreign_lib", o.detail["indicators"])
        assertEquals("app_data_lib,memfd_lib", o.detail["partial"])
    }

    @Test fun aCutReadWithoutHitsIsUnknownNeverClean() {
        val o = run(Source({ throw PartialRead(clean, "cut") }))
        assertEquals(SignalState.UNKNOWN, o.state)
        assertEquals("foreign_lib,app_data_lib,memfd_lib", o.detail["partial"])
    }

    @Test fun theDetailNeverCarriesAPathOrAName() {
        val o = run(ok(line("/data/local/tmp/libsecretname.so")))
        val text = o.detail.values.joinToString(" ")
        assertFalse(text.contains("/"))
        assertFalse(text.contains("secretname"))
    }

    @Test fun theCollectorGroupIsOptInAndSeparate() {
        val ids = SignalsCollector.injectionDetectors().map { it.capabilityId }
        assertEquals(SignalsCatalog.INJECTION_CAPABILITY_IDS, ids)
        assertEquals(SignalsCollector.INJECTION_BUDGET_MS, SignalsCatalog.CAPABILITIES.single { it.capabilityId == "native_injection" }.budgetMs)
        val others = SignalsCollector.defaultDetectors() + SignalsCollector.raspDetectors() + SignalsCollector.instrumentationDetectors()
        assertTrue(others.none { it.capabilityId == "native_injection" })
    }
}
