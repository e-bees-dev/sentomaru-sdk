package br.com.ebees.sentomaru.sdk

import java.io.File
import org.junit.Assert.*
import org.junit.Test

/** The verdict against verification/sdk/vectors/verdict-v1-vectors.json (one case per line). */
class SentomaruVerdictTest {
    private val vectors = listOf("verification/sdk/vectors/verdict-v1-vectors.json", "../../../verification/sdk/vectors/verdict-v1-vectors.json",
        "../../verification/sdk/vectors/verdict-v1-vectors.json").map { File(it) }.first { it.isFile }.readLines()

    private fun value(line: String, name: String) = Regex("\"$name\": \"([^\"]*)\"").find(line)?.groupValues?.get(1)

    @Test fun vectors() {
        val cases = vectors.filter { it.trimStart().startsWith("{\"name\"") }
        assertTrue(cases.size > 50)
        cases.forEach { line ->
            val name = value(line, "name")!!
            val error = value(line.substringBefore("\"expect\""), "error")
            val got = if (error != null) SentomaruVerdict.fromErrorCode(error) else {
                val status = Regex("\"status\": ([0-9]+)").find(line)!!.groupValues[1].toInt()
                val body = line.substringAfter("\"body\": ").substringBefore(", \"route\": ").substringBefore(", \"presence\": ").substringBefore(", \"expect\": ")
                    .takeIf { it != "null" }
                SentomaruVerdict.fromResponse(status, body, value(line, "route"), presenceExpected = "\"presence\": true" in line)
            }
            val expect = line.substringAfter("\"expect\": ")
            if (expect.startsWith("null")) {
                assertNull(name, got)
            } else {
                assertNotNull(name, got)
                assertEquals(name, value(expect, "outcome"), got!!.outcome.wire)
                assertEquals(name, value(expect, "type"), got.type)
                assertEquals(name, value(expect, "retry"), got.retry)
                assertEquals(name, got.type == null, got.message() == null)
            }
        }
    }
}
