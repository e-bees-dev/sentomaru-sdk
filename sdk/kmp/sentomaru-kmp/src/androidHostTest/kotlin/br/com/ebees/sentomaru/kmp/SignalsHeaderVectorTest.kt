package br.com.ebees.sentomaru.kmp

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/** The header the native iOS encoder produces (shared vector, also checked by the Swift and .NET tests) must be what the KMP encoder produces. */
class SignalsHeaderVectorTest {
    private fun vector(): String {
        var dir: File? = File("").absoluteFile
        while (dir != null) {
            val f = File(dir, "verification/sdk/vectors/ios-signals-snapshot-v1.json")
            if (f.isFile) return f.readText().trim()
            dir = dir.parentFile
        }
        return assertNotNull(null, "ios-signals-snapshot-v1.json not found above the module")
    }

    private fun o(id: String, state: String, data: Map<String, String>) =
        SignalObservation(id, "1.0.0", state, "client_observed", "2026-10-29T12:00:00.000Z", data)

    @Test
    fun kmpEncoderEqualsTheNativeIosVectorByteForByte() {
        val snap = SignalsSnapshot(
            "2026-10-29T12:00:00.000Z", 0,
            listOf(
                o("debug_attached", "not_detected", mapOf("debugger_connected" to "false")),
                o("emulator_detected", "not_detected", mapOf("matched_indicators" to "none")),
                o("root_indicated", "not_detected", mapOf("sandbox_write" to "false", "jb_path" to "false", "hooking_library" to "false")),
                o("app_signing_digest", "unsupported", emptyMap()),
                o("installer_source", "unknown", mapOf("reason" to "not_applicable")),
                o("os_version", "detected", mapOf("release" to "18.1.0", "platform" to "ios")),
            ),
        )
        assertEquals(vector(), SignalsHeader.encode(snap))
    }
}
