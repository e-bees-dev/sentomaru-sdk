package br.com.ebees.sentomaru.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * The shared location vectors: this core produces the same signature base and Signature-Input, byte for byte, with the
 * position covered when present and absent from both otherwise. ECDSA is randomized: signatures are not compared.
 */
class LocationSignatureVectorsTest {
    private val text = VectorFile.dir().resolve("../../../contracts/sdk/location-signature-v1-vectors.json").canonicalFile.readText()

    /** The string members called [name], in file order (the core has no JSON dependency). */
    private fun strings(block: String, name: String): List<String> =
        Regex("\"" + Regex.escape(name) + "\": \"((?:[^\"\\\\]|\\\\.)*)\"").findAll(block).map {
            it.groupValues[1].replace("\\\"", "\"").replace("\\n", "\n")
        }.toList()

    private fun case(name: String) = text.split("\"name\": ").single { it.startsWith("\"$name\"") }

    @Test
    fun signatureBaseAndInputMatchTheSharedVectors() {
        val created = Regex("\"created\": (\\d+)").find(text)!!.groupValues[1].toLong()
        val uri = strings(text, "uri").single()
        val body = Base64.getDecoder().decode(strings(text, "bodyBase64").single())
        for (name in listOf("signed", "signed-with-operation-id", "unsigned")) {
            val block = case(name)
            val input = strings(block, "Signature-Input").single()
            val base = strings(block, "signatureBase").single()
            val headers = (Profile.CALLER_HEADERS + Profile.OPTIONAL_HEADERS)
                .filter { "\"$it\"" in input }
                .associateWith { strings(block, it).single() }
            val params = SignatureParams(created, created + 60, Regex("nonce=\"([^\"]+)\"").find(input)!!.groupValues[1],
                Regex("keyid=\"([^\"]+)\"").find(input)!!.groupValues[1])
            val signed = MessageSigner.sign(FrozenRequest("POST", uri, headers, body), params) { ByteArray(Profile.SIGNATURE_BYTES) }
            assertEquals(name, input, signed.header(Profile.SIGNATURE_INPUT))
            assertEquals(name, base, String(signed.signatureBase(), Charsets.US_ASCII))
            assertEquals(name, name != "unsigned", Profile.LOCATION_HEADER in headers)
        }
        assertTrue(Profile.OPTIONAL_HEADERS.last() == Profile.LOCATION_HEADER)
    }
}
