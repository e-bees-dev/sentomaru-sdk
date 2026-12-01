package br.com.ebees.sentomaru.kmp

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.json.JSONObject

/**
 * Parity with the Android encoder (verification/sdk/vectors/signals-header-parity-v1.json): the KMP encoder must write exactly the
 * `kmpOutput` of every case. The Android side reads the same file (SignalsHeaderParityTest in sdk/android/signals); that the two texts are
 * the same JSON value where the file says so is checked offline by verification/devsecops/test_signals_header_parity.py.
 */
class SignalsHeaderParityTest {
    private val vector: JSONObject by lazy {
        var dir: File? = File("").absoluteFile
        while (dir != null) {
            val f = File(dir, "verification/sdk/vectors/signals-header-parity-v1.json")
            if (f.isFile) return@lazy JSONObject(f.readText())
            dir = dir.parentFile
        }
        assertNotNull(null, "signals-header-parity-v1.json not found above the module")
        error("unreachable")
    }

    @Test
    fun theVectorIsWrittenForThisCatalog() {
        assertEquals(SignalsHeader.CATALOG_VERSION, vector.getString("catalogVersion"))
        assertTrue(vector.getJSONArray("cases").length() >= 8)
    }

    @Test
    fun theKmpEncoderWritesExactlyTheKmpOutputOfEveryCase() {
        val cases = vector.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val obs = c.getJSONArray("observations")
            val observations = (0 until obs.length()).map { j ->
                val o = obs.getJSONObject(j)
                val pairs = o.getJSONArray("detail")
                val data = LinkedHashMap<String, String>()
                for (k in 0 until pairs.length()) data[pairs.getJSONArray(k).getString(0)] = pairs.getJSONArray(k).getString(1)
                SignalObservation(o.getString("capabilityId"), o.getString("version"), o.getString("state"), "client_observed", o.getString("observedAt"), data)
            }
            val snapshot = SignalsSnapshot(c.getString("collectedAt"), c.getLong("durationMs"), observations)
            assertEquals(c.getString("kmpOutput"), SignalsHeader.encode(snapshot), c.getString("name"))
        }
    }
}
