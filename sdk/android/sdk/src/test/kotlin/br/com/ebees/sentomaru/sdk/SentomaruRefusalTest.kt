package br.com.ebees.sentomaru.sdk

import java.io.File
import org.junit.Assert.*
import org.junit.Test

/** #638: the classifier against contracts/sdk/gate-refusals-v1-vectors.json (one case per line). */
class SentomaruRefusalTest {
    private val vectors = listOf("contracts/sdk/gate-refusals-v1-vectors.json", "../../../contracts/sdk/gate-refusals-v1-vectors.json",
        "../../contracts/sdk/gate-refusals-v1-vectors.json").map { File(it) }.first { it.isFile }.readLines()

    private fun value(line: String, name: String) = Regex("\"$name\": \"([^\"]*)\"").find(line)?.groupValues?.get(1)

    @Test fun vectors() {
        val cases = vectors.filter { it.trimStart().startsWith("{\"name\"") }
        assertTrue(cases.size > 25)
        cases.forEach { line ->
            val name = value(line, "name")!!
            val status = Regex("\"status\": ([0-9]+)").find(line)!!.groupValues[1].toInt()
            val body = line.substringAfter("\"body\": ").substringBefore(", \"route\": ").substringBefore(", \"presence\": ").substringBefore(", \"expect\": ")
                .let { if (it.startsWith("{")) it else if (it == "null") null else it.trim('"') }
            val got = SentomaruRefusal.fromResponse(status, body, value(line, "route"), presenceExpected = "\"presence\": true" in line)
            val expect = line.substringAfter("\"expect\": ")
            if (expect.startsWith("null")) {
                assertNull(name, got)
            } else {
                assertNotNull(name, got)
                assertEquals(name, value(expect, "type"), got!!.type)
                assertEquals(name, value(expect, "retry"), got.retry)
                assertEquals(name, value(expect, "challengeKind"), got.challengeKind)
            }
        }
    }

    @Test fun textsAndDetails() {
        val down = SentomaruRefusal.fromResponse(503, """{"code":"integrity-unavailable"}""")!!
        assertTrue(down.message().contains("Nada foi enviado"))
        assertTrue(down.message("en-US").contains("Nothing was sent"))
        assertEquals("x", down.message(overrides = mapOf("integrityUnavailable" to "x")))
        assertEquals("SM-H503", down.supportCode)
        assertEquals(30, SentomaruRefusal.fromResponse(429, null, retryAfterHeader = "30")!!.retryAfterSeconds)
        assertEquals("policy-denied", SentomaruRefusal.fromResponse(403, """{"code":"ROOT_DETECTED"}""")!!.serverCode)
    }

    @Test fun everyTypeHasBothTexts() {
        SentomaruRefusalTable.retry.keys.forEach {
            assertNotNull(it, SentomaruRefusalTable.textsPt[it])
            assertNotNull(it, SentomaruRefusalTable.textsEn[it])
        }
    }
}
