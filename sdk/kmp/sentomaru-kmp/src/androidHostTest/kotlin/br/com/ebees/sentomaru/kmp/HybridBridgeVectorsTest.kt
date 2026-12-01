package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.hybrid.EnrollmentTransport
import br.com.ebees.sentomaru.sdk.SentomaruClient as NativeClient
import br.com.ebees.sentomaru.signals.SignalObservation as NativeObservation
import br.com.ebees.sentomaru.signals.SignalState
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.json.JSONObject

/**
 * The KMP layer reads the shared hybrid-bridge vectors (contracts/sdk/hybrid-bridge-v1-vectors.json) through its own mapping:
 * what `collectSignals` makes of a native observation is the `reply` of every `snapshots` and `screenCapture` vector. The `bytes` and
 * `bytesRejected` vectors do not apply: KMP's `bytes` is a ByteArray, with no Base64 (contracts/sdk/kmp-api-v1.md). The file changing
 * makes this test fail, or this test stops naming the file and the shared-vectors matrix fails.
 */
class HybridBridgeVectorsTest {
    private val vectors: JSONObject by lazy {
        JSONObject(File(System.getProperty("sentomaru.contracts.dir"), "sdk/hybrid-bridge-v1-vectors.json").readText())
    }

    private fun native(o: JSONObject) = NativeObservation(
        capabilityId = o.getString("capabilityId"), version = o.getString("version"), state = SignalState.valueOf(o.getString("state")),
        source = o.getString("source"), observedAt = o.getString("observedAt"),
        detail = o.getJSONObject("detail").let { d -> d.keys().asSequence().associateWith { d.getString(it) } },
    )

    private suspend fun collect(observations: JSONArray): List<SignalObservation> {
        val common = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")
        val list = (0 until observations.length()).map { native(observations.getJSONObject(it)) }
        val client = AndroidSentomaruClient(NativeClient(common.toNative(), NoKeys, MemoryStore()),
            EnrollmentTransport(setOf("consumer.example")), { list })
        return client.collectSignals()
    }

    private suspend fun check(name: String, observations: JSONArray, reply: JSONObject) {
        val expected = reply.getJSONArray("observations")
        val actual = collect(observations)
        assertEquals(expected.length(), actual.size, name)
        for (i in actual.indices) {
            val e = expected.getJSONObject(i)
            val a = actual[i]
            assertEquals(e.getString("capabilityId"), a.capabilityId, name)
            assertEquals(e.getString("version"), a.version, name)
            assertEquals(e.getString("state"), a.state, name)
            assertEquals(e.getString("source"), a.source, name)
            assertEquals(e.getString("observedAt"), a.observedAt, name)
            assertEquals(e.getJSONObject("data").let { d -> d.keys().asSequence().associateWith { d.getString(it) } }, a.data, name)
        }
    }

    @Test fun collectSignalsMakesTheReplyOfEveryVector() = runTest {
        val screen = vectors.getJSONArray("screenCapture")
        val snapshots = vectors.getJSONArray("snapshots")
        assertTrue(screen.length() >= 8 && snapshots.length() >= 4)
        for (i in 0 until screen.length()) {
            val c = screen.getJSONObject(i)
            check(c.getString("name"), JSONArray().put(c.getJSONObject("observation")), c.getJSONObject("reply"))
        }
        for (i in 0 until snapshots.length()) {
            val s = snapshots.getJSONObject(i)
            check(s.getString("name"), s.getJSONArray("observations"), s.getJSONObject("reply"))
        }
    }
}
