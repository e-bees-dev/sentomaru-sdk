package probe

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

/** Platform-provided client over a fresh installation (no network, no enrollment). */
expect fun freshProbeClient(): ProbeClient

class StateProbeTest {
    @Test
    fun freshInstallationIsNotEnrolled() = runTest {
        val client: ProbeClient = freshProbeClient()
        assertEquals("NotEnrolled", client.state())
    }
}
