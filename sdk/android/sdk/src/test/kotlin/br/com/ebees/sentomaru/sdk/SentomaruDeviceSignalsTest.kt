package br.com.ebees.sentomaru.sdk

import br.com.ebees.sentomaru.signals.SignalsCollector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** `device-signals` as the app reads it: all-or-nothing, catalog order, nothing collected here. */
class SentomaruDeviceSignalsTest {
    @Test fun theIdsAreTheRaspCapabilitiesOfTheCollectorInCatalogOrder() {
        assertEquals(SignalsCollector.raspDetectors().map { it.capabilityId }, SentomaruDeviceSignals.IDS)
    }

    @Test fun aListIsUsedOnlyWhenEveryEntryIsKnownAndNoneRepeats() {
        assertEquals(listOf("app_debuggable", "root_artifacts"), SentomaruDeviceSignals.parse("root_artifacts,app_debuggable"))
        for (bad in listOf(null, "", ",", "app_debuggable,", "app_debuggable,app_debuggable", "app_debuggable,nope", "APP_DEBUGGABLE", " app_debuggable", "a".repeat(513)))
            assertEquals(bad, emptyList<String>(), SentomaruDeviceSignals.parse(bad))
    }

    @Test fun theCollectorHasTheDefaultDetectorsPlusTheNamedOnesAndTheDeadline() {
        val collector = SentomaruDeviceSignals.collectorFor("hook_framework_java,app_debuggable")!!
        val defaults = SignalsCollector.defaultDetectors().map { it.capabilityId }
        assertEquals(defaults + listOf("app_debuggable", "hook_framework_java"), collector.detectors.map { it.capabilityId })
        assertEquals(SignalsCollector.RASP_DEADLINE_MS, collector.deadlineMs)
    }

    @Test fun noListMeansNoCollector() {
        assertNull(SentomaruDeviceSignals.collectorFor(null))
        assertNull(SentomaruDeviceSignals.collectorFor("app_debuggable,nope"))
    }

    @Test fun theKeyAndTheIdsAreTheOnesTheCliAndTheRuntimeUse() {
        val root = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "protect-runtime").isDirectory }
        val runtime = File(root, "protect-runtime/src/main/java/br/com/ebees/sentomaru/runtime/SentomaruRuntime.java").readText()
        val cli = File(root, "protect/src/main/kotlin/br/com/ebees/sentomaru/protect/DeviceSignals.kt").readText()
        assertTrue(runtime.contains("\"${SentomaruDeviceSignals.META_KEY}\"") && cli.contains("\"${SentomaruDeviceSignals.META_KEY}\""))
        assertTrue(cli.contains("DeviceSignalsControl") && File(root, "protect/src/main/kotlin/br/com/ebees/sentomaru/protect/Controls.kt").readText()
            .contains("const val PROVIDER = \"${SentomaruDeviceSignals.PROVIDER_CLASS}\""))
        for (id in SentomaruDeviceSignals.IDS) assertTrue(id, runtime.contains("\"$id\"") && cli.contains("\"$id\""))
    }
}
