package br.com.ebees.sentomaru.kmp

import kotlin.test.Test
import kotlin.test.assertEquals

class ApiTest {
    @Test
    fun exceptionCarriesOnlyTheStableCode() {
        val e = SentomaruException("Unsupported:APP_ATTEST")
        assertEquals("Unsupported:APP_ATTEST", e.code)
        assertEquals("Unsupported:APP_ATTEST", e.message)
    }

    @Test
    fun stateNamesAreTheNativeOnes() {
        assertEquals(listOf("NotEnrolled", "EnrollmentRequired", "Enrolled", "KeyInvalidated"), InstallationState.entries.map { it.name })
    }
}
