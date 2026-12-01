package br.com.ebees.sentomaru.signals

import br.com.ebees.sentomaru.signals.detectors.NativeInstrumentationDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * D-19 (catalog 1.16.0): `native_instrumentation` is registered, opt-in and consultive. The detector's own states are
 * covered by `NativeInstrumentationDetectorTest`; here only the registration is kept.
 */
class InstrumentationSignalsTest {
    @Test
    fun theInstrumentationListHoldsExactlyNativeInstrumentationAndIsOptIn() {
        val ids = SignalsCollector.instrumentationDetectors().map { it.capabilityId }
        assertEquals(listOf("native_instrumentation"), ids)
        assertEquals(SignalsCatalog.INSTRUMENTATION_CAPABILITY_IDS, ids)
        for (other in listOf(
            SignalsCollector.defaultDetectors(), SignalsCollector.raspDetectors(), SignalsCollector.deviceThreatDetectors(),
            SignalsCollector.screenDetectors(), SignalsCollector.sessionDetectors(),
        )) assertTrue(other.none { it.capabilityId in ids })
    }

    @Test
    fun theCatalogBudgetAndVersionAreTheDetectors() {
        val cap = SignalsCatalog.CAPABILITIES.first { it.capabilityId == "native_instrumentation" }
        val detector = NativeInstrumentationDetector()
        assertEquals(detector.budgetMs, cap.budgetMs)
        assertEquals(detector.version, cap.version)
        assertEquals(SignalsCollector.INSTRUMENTATION_BUDGET_MS, cap.budgetMs)
        assertEquals(listOf("android", "ios"), cap.supportedPlatforms)
    }
}
