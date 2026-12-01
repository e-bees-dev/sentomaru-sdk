package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.BootIntegritySource
import br.com.ebees.sentomaru.signals.detectors.BootIntegrityDetector
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * Android RASP `boot_integrity` (catalog 1.20.0): the kernel command line and the SELinux enforce file, with a double of the two
 * reads. Nothing was measured on a device, and whether an untrusted app may read both files was not checked on any.
 */
class BootIntegrityDetectorTest {
    private val clock = Clock.fixed(Instant.parse("2026-11-24T22:00:00Z"), ZoneOffset.UTC)
    private val context: Context = object : android.content.ContextWrapper(null) {}

    private class Source(var cmdline: () -> String, var enforce: () -> String = { "1\n" }) : BootIntegritySource {
        override fun cmdline() = cmdline.invoke()
        override fun selinuxEnforce() = enforce.invoke()
    }

    private val green = "console=ttyMSM0 androidboot.verifiedbootstate=green androidboot.flash.locked=1 androidboot.vbmeta.device_state=locked"
    private fun run(source: Source) = BootIntegrityDetector(clock, source).detect(context)
    private fun cmd(text: String) = Source({ text })

    @Test fun aLockedEnforcingDeviceIsNotDetectedAndEveryCheckRan() {
        val o = run(cmd(green))
        assertEquals("boot_integrity", o.capabilityId)
        assertEquals(SignalState.NOT_DETECTED, o.state)
        assertEquals("none", o.detail["indicators"])
        assertNull(o.detail["partial"])
        assertEquals("client_observed", o.source)
        assertEquals("1.0.0", o.version)
    }

    @Test fun eachBootloaderTokenAloneIsBootloaderUnlocked() {
        for (text in listOf(
            "androidboot.verifiedbootstate=orange", "androidboot.verifiedbootstate=green androidboot.vbmeta.device_state=unlocked",
            "androidboot.verifiedbootstate=green androidboot.flash.locked=0",
        )) {
            val o = run(cmd(text))
            assertEquals(text, SignalState.DETECTED, o.state)
            assertEquals(text, "bootloader_unlocked", o.detail["indicators"])
        }
    }

    @Test fun yellowAndRedAreACustomBootStateAndNotAnUnlockedBootloader() {
        for (state in listOf("yellow", "red", "YELLOW")) {
            val o = run(cmd("androidboot.verifiedbootstate=$state androidboot.flash.locked=1"))
            assertEquals(state, SignalState.DETECTED, o.state)
            assertEquals(state, "boot_state_custom", o.detail["indicators"])
        }
    }

    @Test fun permissiveSelinuxIsDetectedAndEnforcingIsNot() {
        val permissive = run(Source({ green }, { "0" }))
        assertEquals(SignalState.DETECTED, permissive.state)
        assertEquals("selinux_permissive", permissive.detail["indicators"])
        assertEquals(SignalState.NOT_DETECTED, run(Source({ green }, { "1" })).state)
    }

    @Test fun severalIndicatorsAreAllReportedInAStableOrder() {
        val o = run(Source({ "androidboot.verifiedbootstate=orange" }, { "0" }))
        assertEquals("bootloader_unlocked,selinux_permissive", o.detail["indicators"])
    }

    @Test fun aCommandLineWithoutAnyBootStateTokenIsUnknownNeverClean() {
        val o = run(cmd("console=ttyMSM0 quiet"))
        assertEquals(SignalState.UNKNOWN, o.state)
        assertEquals("none", o.detail["indicators"])
        assertTrue(o.detail.getValue("partial").contains("bootloader_unlocked"))
        assertTrue(o.detail.getValue("partial").contains("boot_state_custom"))
    }

    @Test fun aDeniedOrEmptyCommandLineIsUnknown() {
        for (read in listOf<() -> String>({ throw IOException("denied") }, { "" }, { "   \n" })) {
            val o = run(Source(read))
            assertEquals(SignalState.UNKNOWN, o.state)
            assertTrue(o.detail.getValue("partial").contains("boot_state_custom"))
        }
    }

    @Test fun aDeniedOrOddSelinuxReadIsUnknownAndKeepsTheOtherHits() {
        for (read in listOf<() -> String>({ throw IOException("denied") }, { "" }, { "x" })) {
            val clean = run(Source({ green }, read))
            assertEquals(SignalState.UNKNOWN, clean.state)
            assertEquals("selinux_permissive", clean.detail["partial"])
            val hit = run(Source({ "androidboot.verifiedbootstate=orange" }, read))
            assertEquals(SignalState.DETECTED, hit.state)
            assertEquals("bootloader_unlocked", hit.detail["indicators"])
        }
    }

    @Test fun theObservationNeverCarriesTheCommandLine() {
        val o = run(Source({ "androidboot.serialno=R58N123ABCD androidboot.verifiedbootstate=orange" }))
        assertFalse(o.toString().contains("R58N123ABCD"))
        assertFalse(o.toString().contains("serialno"))
    }

    @Test fun aSourceThatThrowsAnErrorIsAnErrorStateNotACrash() {
        val o = run(Source({ throw IllegalStateException("x") }))
        assertTrue(o.state == SignalState.UNKNOWN || o.state == SignalState.ERROR)
    }
}
