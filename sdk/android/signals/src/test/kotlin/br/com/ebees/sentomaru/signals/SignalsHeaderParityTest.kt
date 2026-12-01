package br.com.ebees.sentomaru.signals

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Parity of the `x-sentomaru-signals` header with the KMP encoder (verification/sdk/vectors/signals-header-parity-v1.json): this encoder
 * must write exactly the `androidOutput` of every case. The KMP side reads the same file (SignalsHeaderParityTest in sdk/kmp) and the
 * offline test verification/devsecops/test_signals_header_parity.py checks that the two texts are the same JSON value where the file says so.
 * Nothing here changes the encoder: the file records how it differs (detail order, instants as `Instant.toString()`, escapes).
 */
class SignalsHeaderParityTest {
    private val vector: Map<String, Any?> by lazy {
        var dir: File? = File("").absoluteFile
        while (dir != null) {
            val f = File(dir, "verification/sdk/vectors/signals-header-parity-v1.json")
            if (f.isFile) {
                @Suppress("UNCHECKED_CAST")
                return@lazy StrictJson.parse(f.readText()) as Map<String, Any?>
            }
            dir = dir.parentFile
        }
        error("signals-header-parity-v1.json not found above the module")
    }

    @Suppress("UNCHECKED_CAST")
    private fun cases() = vector["cases"] as List<Map<String, Any?>>

    @Test
    fun theVectorIsWrittenForThisCatalog() {
        assertEquals(SignalsCatalog.VERSION, vector["catalogVersion"])
        assertTrue(cases().size >= 8)
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun theAndroidEncoderWritesExactlyTheAndroidOutputOfEveryCase() {
        for (case in cases()) {
            val observations = (case["observations"] as List<Map<String, Any?>>).map { o ->
                val detail = LinkedHashMap<String, String>()
                for (pair in o["detail"] as List<List<String>>) detail[pair[0]] = pair[1]
                SignalObservation(
                    capabilityId = o["capabilityId"] as String, version = o["version"] as String,
                    state = SignalState.valueOf((o["state"] as String).uppercase()), observedAt = o["observedAt"] as String, detail = detail,
                )
            }
            val snapshot = SignalsSnapshot(SignalsCatalog.VERSION, case["collectedAt"] as String, (case["durationMs"] as Number).toLong(), observations)
            assertEquals(case["name"] as String, case["androidOutput"], snapshot.toJson())
        }
    }
}
