package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.BootIntegrityDetector
import br.com.ebees.sentomaru.signals.detectors.BootIntegritySource
import br.com.ebees.sentomaru.signals.detectors.NativeInjectionDetector
import br.com.ebees.sentomaru.signals.detectors.NativeInjectionSource
import br.com.ebees.sentomaru.signals.detectors.NativeInstrumentationDetector
import br.com.ebees.sentomaru.signals.detectors.NativeInstrumentationSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.Executor

/**
 * Signal events of `native_instrumentation` (D-19) and `native_injection` (catalog 1.19.0): the event vocabulary is closed, every
 * code the two detectors write is in it, and the paths, thread and library names the detectors read never reach an event.
 * Doubles only; nothing was measured on a device.
 */
class SignalEventsNativeTest {
    private val clock = Clock.fixed(Instant.parse("2026-11-24T10:00:00Z"), ZoneOffset.UTC)
    private val context: Context = object : android.content.ContextWrapper(null) {}
    private val direct = Executor { it.run() }

    private class Recorder : SentomaruSignalEventListener {
        val events = mutableListOf<SentomaruSignalEvent>()
        override fun onSignalEvent(event: SentomaruSignalEvent) { events += event }
    }

    private class Instr(
        val status: List<String>, val maps: List<String>, val threads: List<String>, val port: Boolean, val fail: Boolean = false,
    ) : NativeInstrumentationSource {
        override fun statusLines() = if (fail) throw IOException("x") else status
        override fun mapsLines() = if (fail) throw IOException("x") else maps
        override fun threadNames() = if (fail) throw IOException("x") else threads
        override fun fridaPortOpen() = if (fail) throw IOException("x") else port
    }

    private class Inject(val maps: List<String>, val preload: String?, val fail: Boolean = false) : NativeInjectionSource {
        override fun mapsLines() = if (fail) throw IOException("x") else maps
        override fun ldPreload() = if (fail) throw IOException("x") else preload
    }

    private class Boot(val cmd: String, val enforce: String, val fail: Boolean = false) : BootIntegritySource {
        override fun cmdline() = if (fail) throw IOException("x") else cmd
        override fun selinuxEnforce() = if (fail) throw IOException("x") else enforce
    }

    private fun line(path: String) = "7f00000000-7f00001000 r-xp 00000000 fd:00 1234 $path"
    private fun snapshot(vararg o: SignalObservation) = SignalsSnapshot(SignalsCatalog.VERSION, "2026-11-24T10:00:00Z", 1, o.toList())

    private val dirtyInstr = Instr(
        listOf("TracerPid:\t4242"), listOf(line("/data/local/tmp/frida-agent-64.so"), line("/system/framework/xposedbridge.jar")),
        listOf("gum-js-loop"), true,
    )
    private val dirtyInject = Inject(
        listOf(line("/data/local/tmp/libsecretagent.so"), line("/data/data/br.com.app/files/libdrop.so"), line("/memfd:agent (deleted)")),
        "/data/local/tmp/libpreload.so",
    )

    @Test fun everyCodeTheTwoDetectorsWriteIsInTheAllowlist() {
        val instr = listOf(dirtyInstr, Instr(listOf("TracerPid:\t0"), emptyList(), emptyList(), false), Instr(emptyList(), emptyList(), emptyList(), false, fail = true))
        val inject = listOf(dirtyInject, Inject(emptyList(), null), Inject(emptyList(), null, fail = true))
        val seen = mutableSetOf<String>()
        for (s in instr) {
            val o = NativeInstrumentationDetector(clock, s).detect(context)
            val raw = SentomaruSignalEvents.rawReasonCodes(o.capabilityId, o.detail)
            assertTrue("${o.capabilityId} $raw", SignalsCatalog.EVENT_REASON_CODES.getValue(o.capabilityId).containsAll(raw))
            seen += raw
        }
        for (s in inject) {
            val o = NativeInjectionDetector(clock, s).detect(context)
            val raw = SentomaruSignalEvents.rawReasonCodes(o.capabilityId, o.detail)
            assertTrue("${o.capabilityId} $raw", SignalsCatalog.EVENT_REASON_CODES.getValue(o.capabilityId).containsAll(raw))
            seen += raw
        }
        val boots = listOf(Boot("androidboot.verifiedbootstate=orange androidboot.serialno=R58N123ABCD", "0"), Boot("androidboot.verifiedbootstate=yellow", "1"),
            Boot("quiet", "1"), Boot("", "", fail = true))
        for (s in boots) {
            val o = BootIntegrityDetector(clock, s).detect(context)
            val raw = SentomaruSignalEvents.rawReasonCodes(o.capabilityId, o.detail)
            assertTrue("${o.capabilityId} $raw", SignalsCatalog.EVENT_REASON_CODES.getValue(o.capabilityId).containsAll(raw))
            assertFalse(o.toString().contains("R58N123ABCD"))
            seen += raw
        }
        // The doubles together reach every indicator code and the partial code (timeout comes from the collector deadline).
        val expected = SignalsCatalog.EVENT_REASON_CODES.getValue("native_instrumentation") +
            SignalsCatalog.EVENT_REASON_CODES.getValue("native_injection") +
            SignalsCatalog.EVENT_REASON_CODES.getValue("boot_integrity") - "timeout"
        assertEquals(expected, seen)
        for (id in listOf("native_instrumentation", "native_injection", "boot_integrity")) {
            assertTrue(id, SignalsCatalog.EVENT_REASON_CODES.getValue(id).containsAll(SentomaruSignalEvents.rawReasonCodes(id, mapOf("timeout" to "overrun"))))
        }
    }

    @Test fun aDetectionBecomesAnEventWithOnlyFixedCodes() {
        val events = SentomaruSignalEvents()
        val recorder = Recorder().also { events.addListener(direct, it) }
        events.observe(snapshot(
            NativeInstrumentationDetector(clock, dirtyInstr).detect(context),
            NativeInjectionDetector(clock, dirtyInject).detect(context),
        ))
        assertEquals(listOf("native_instrumentation", "native_injection"), recorder.events.map { it.type })
        assertTrue(recorder.events.all { it.state == SignalState.DETECTED && it.kind == SentomaruSignalEvent.Kind.SIGNAL })
        assertEquals(
            listOf("tracer_attached", "frida_map", "hook_map", "frida_thread", "frida_port"),
            recorder.events[0].reasonCodes,
        )
        assertEquals(listOf("ld_preload", "foreign_lib", "app_data_lib", "memfd_lib"), recorder.events[1].reasonCodes)
        val text = recorder.events.joinToString { it.toString() }
        for (secret in listOf("frida-agent", "libsecretagent", "libdrop", "libpreload", "gum-js-loop", "4242", "/data/local/tmp")) {
            assertFalse(secret, secret in text)
        }
        // The same state again emits nothing; a change does.
        events.observe(snapshot(NativeInjectionDetector(clock, dirtyInject).detect(context)))
        assertEquals(2, recorder.events.size)
        events.observe(snapshot(NativeInjectionDetector(clock, Inject(emptyList(), null)).detect(context)))
        assertEquals(SignalState.NOT_DETECTED, recorder.events.last().state)
    }
}
