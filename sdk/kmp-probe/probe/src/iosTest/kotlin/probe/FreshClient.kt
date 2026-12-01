package probe

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinx.coroutines.test.runTest

// The common test runs over in-memory seams: an unhosted K/N test executable has no Keychain entitlement.
actual fun freshProbeClient(): ProbeClient = createProbeClientInMemory()

class KeychainProbeTest {
    /** Fact observed in K1: the real `live` path answers the SDK's stable code, which crosses back as a ProbeException. */
    @Test
    fun liveKeychainPathReportsStableCodeWhenUnhosted() = runTest {
        val e = assertFailsWith<ProbeException> { createProbeClient(PlatformContext()).state() }
        assertEquals("StorageUnavailable", e.code.removePrefix("probe.ProbeException: "))
    }
}
