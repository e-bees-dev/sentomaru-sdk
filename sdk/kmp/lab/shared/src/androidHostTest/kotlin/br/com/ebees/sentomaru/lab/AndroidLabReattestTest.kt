package br.com.ebees.sentomaru.lab

import br.com.ebees.sentomaru.kmp.ReattestationOutcome
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AndroidLabReattestTest {
    private fun completed(hardware: String = "hardware", attestation: String = "verified") = ReattestationOutcome.Completed(
        "inst-secret-id", "challenge-secret-id", "2026-11-29T12:00:00Z", hardware, attestation, null, "matched", null, "matched", null, false,
    )

    @Test fun completedPrintsBothStatesAndNoIdentifier() {
        val text = describeReattestation(completed())
        assertTrue(text.startsWith("Completed hardwareStatus=hardware attestationStatus=verified"), text)
        assertFalse(text.contains("inst-secret-id") || text.contains("challenge-secret-id") || text.contains("2026-11-29"), text)
    }

    @Test fun aStatusThatIsNotAShortWordNeverReachesTheLog() {
        val text = describeReattestation(completed(hardware = "tok=abc def/ghi", attestation = "x".repeat(60)))
        assertTrue(text.contains("hardwareStatus=? attestationStatus=?"), text)
    }

    @Test fun notNowAndRefusedKeepOnlyReasonCodeAndStatus() {
        assertEquals("NotNow RATE_LIMITED", describeReattestation(ReattestationOutcome.NotNow("RATE_LIMITED", 60_000)))
        assertEquals("Refused CHALLENGE_EXPIRED HTTP 410", describeReattestation(ReattestationOutcome.Refused("CHALLENGE_EXPIRED", 410)))
    }
}
