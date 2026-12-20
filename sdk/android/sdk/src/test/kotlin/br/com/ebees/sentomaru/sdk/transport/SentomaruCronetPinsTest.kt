package br.com.ebees.sentomaru.sdk.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.Base64
import java.util.Date

/**
 * G14 (#754, Cronet): host tests (JVM, no Cronet, no device). Proves the section parse with the React Native field
 * paths and the arguments handed to `addPublicKeyPins`; never what Cronet does with them.
 */
class SentomaruCronetPinsTest {
    private fun digest(seed: Int): ByteArray = MessageDigest.getInstance("SHA-256").digest(byteArrayOf(seed.toByte()))
    private fun pin(seed: Int) = "sha256/" + Base64.getEncoder().encodeToString(digest(seed))
    private val sp = ZoneId.of("America/Sao_Paulo")

    private fun section(host: String = "lab-pin.test", includeSubdomains: Boolean = false, pins: String = "\"${pin(1)}\"",
                        backups: String = "\"${pin(2)}\"", expiration: String = "2027-03-31", extra: String = "") =
        "{\"version\":\"1\",\"expiration\":\"$expiration\",\"domains\":[{\"host\":\"$host\",\"includeSubdomains\":$includeSubdomains," +
            "\"pins\":[$pins],\"backupPins\":[$backups]$extra}]}"

    private class Call(val host: String, val sha256: Set<ByteArray>, val includeSubdomains: Boolean, val expiration: Date)

    private fun calls(pins: SentomaruCronetPins, now: LocalDateTime): List<Call> {
        val out = ArrayList<Call>()
        pins.forEachPin(now.atZone(sp).toInstant(), sp) { h, s, i, d -> out += Call(h, s, i, d) }
        return out
    }

    @Test fun eachDomainGivesOneCallWithTheDecodedPinsThenTheBackups() {
        val pins = SentomaruCronetPins.fromProfileSection(section(includeSubdomains = true, pins = "\"${pin(1)}\",\"${pin(3)}\""))
        val c = calls(pins, LocalDateTime.of(2027, 1, 15, 12, 0)).single()
        assertEquals("lab-pin.test", c.host)
        assertTrue(c.includeSubdomains)
        val got = c.sha256.toList()
        assertEquals(3, got.size)
        assertArrayEquals(digest(1), got[0])
        assertArrayEquals(digest(3), got[1])
        assertArrayEquals(digest(2), got[2])
        got.forEach { assertEquals(32, it.size) }
    }

    @Test fun theExpirationDateIsMidnightAtTheStartOfTheDayInTheZone() {
        val pins = SentomaruCronetPins.fromProfileSection(section())
        val expected = Date.from(LocalDateTime.of(2027, 3, 31, 0, 0).atZone(sp).toInstant())
        assertEquals(expected, pins.expirationDate(sp))
        assertEquals(expected, calls(pins, LocalDateTime.of(2027, 3, 31, 0, 0)).single().expiration)
    }

    @Test fun anExpiredPinSetGivesNoCall() {
        val pins = SentomaruCronetPins.fromProfileSection(section())
        assertTrue(pins.isActive(LocalDateTime.of(2027, 3, 31, 0, 0).atZone(sp).toInstant(), sp))
        assertFalse(pins.isActive(LocalDateTime.of(2027, 3, 31, 0, 1).atZone(sp).toInstant(), sp))
        assertEquals(0, calls(pins, LocalDateTime.of(2027, 3, 31, 0, 1)).size)
    }

    @Test fun twoDomainsGiveTwoCallsInOrder() {
        val json = "{\"version\":\"1\",\"expiration\":\"2027-03-31\",\"domains\":[" +
            "{\"host\":\"a.lab-pin.test\",\"includeSubdomains\":false,\"pins\":[\"${pin(1)}\"],\"backupPins\":[\"${pin(2)}\"]}," +
            "{\"host\":\"lab-pin.test\",\"includeSubdomains\":true,\"pins\":[\"${pin(3)}\"],\"backupPins\":[\"${pin(4)}\"]}]}"
        val c = calls(SentomaruCronetPins.fromProfileSection(json), LocalDateTime.of(2027, 1, 1, 0, 0))
        assertEquals(listOf("a.lab-pin.test" to false, "lab-pin.test" to true), c.map { it.host to it.includeSubdomains })
    }

    @Test fun aMalformedSectionIsRefusedWithTheFieldPathOnly() {
        fun path(json: String) = assertThrows(IllegalArgumentException::class.java) { SentomaruCronetPins.fromProfileSection(json) }.message
        val a = "\"${pin(1)}\""
        assertEquals("network-pinning.domains.backupPins", path(section(backups = "")))
        assertEquals("network-pinning.domains.backupPins", path(section(backups = a)))
        assertEquals("network-pinning.domains.pins", path(section(pins = "\"sha256/not-a-pin\"")))
        assertEquals("network-pinning.domains.extra", path(section(extra = ",\"extra\":1")))
        assertEquals("network-pinning.version", path(section().replace("\"version\":\"1\"", "\"version\":\"2\"")))
        assertEquals("network-pinning.expiration", path(section(expiration = "2027-02-30")))
        assertEquals("network-pinning.domains.host", path(section(host = "*.lab-pin.test")))
        assertEquals("network-pinning.domains.includeSubdomains", path(section().replace("\"includeSubdomains\":false", "\"includeSubdomains\":\"no\"")))
        assertEquals("network-pinning", path("not json"))
        assertEquals("network-pinning", path("[1]"))
        assertEquals("network-pinning", path(section() + "x"))
        assertEquals("network-pinning", path("{\"version\":\"1\""))
    }

    @Test fun theReaderKeepsEscapesAndRefusesBrokenText() {
        assertEquals(mapOf("k" to listOf("a\"b", "é", true, null, 1.5)), SectionJson("{\"k\":[\"a\\\"b\",\"\\u00e9\",true,null,1.5]}").document())
        for (bad in listOf("{\"k\":01}", "{\"k\":tru}", "{\"k\" 1}", "{\"k\":\"\n\"}", "[" .repeat(40) + "]".repeat(40))) {
            assertThrows(bad, IllegalStateException::class.java) { SectionJson(bad).document() }
        }
    }
}
