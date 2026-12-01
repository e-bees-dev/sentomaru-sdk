package br.com.ebees.sentomaru.eventlab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AttestationProbeTest {
    private fun tlv(tag: Int, body: ByteArray): ByteArray =
        if (body.size < 128) byteArrayOf(tag.toByte(), body.size.toByte()) + body
        else byteArrayOf(tag.toByte(), 0x82.toByte(), (body.size shr 8).toByte(), body.size.toByte()) + body

    /** `getExtensionValue`: OCTET STRING que embrulha a SEQUENCE; o resto da KeyDescription (listas) vai como lixo qualquer. */
    private fun ext(attVer: Int, attLevel: Int, kmVer: Int, kmLevel: Int, tail: Int = 0): ByteArray {
        val inner = tlv(0x02, byteArrayOf(attVer.toByte())) + tlv(0x0A, byteArrayOf(attLevel.toByte())) +
            tlv(0x02, byteArrayOf(kmVer.toByte())) + tlv(0x0A, byteArrayOf(kmLevel.toByte())) + ByteArray(tail) { 0x04 }
        return tlv(0x04, tlv(0x30, inner))
    }

    @Test fun leOsQuatroCamposEOsNomesDosNiveis() {
        val l = AttestationLevels.parse(ext(100, 2, 100, 2))!!
        assertEquals(2, l.attestationSecurityLevel); assertEquals("StrongBox", l.attestationLevelName); assertEquals("StrongBox", l.keyMintLevelName)
        assertEquals("TrustedEnvironment", AttestationLevels.parse(ext(100, 1, 100, 1))!!.attestationLevelName)
        assertEquals("Software", AttestationLevels.parse(ext(4, 0, 4, 0))!!.keyMintLevelName)
        assertEquals("Desconhecido", AttestationLevels.levelName(9))
    }

    @Test fun aceitaCorpoLongoComComprimentoDeDoisBytes() {
        val l = AttestationLevels.parse(ext(100, 1, 100, 2, tail = 300))!!
        assertEquals(1, l.attestationSecurityLevel); assertEquals(2, l.keyMintSecurityLevel)
    }

    @Test fun formatoInesperadoDevolveNuloSemExcecao() {
        assertNull(AttestationLevels.parse(ByteArray(0)))
        assertNull(AttestationLevels.parse(byteArrayOf(0x04, 0x02, 0x30)))
        assertNull(AttestationLevels.parse(tlv(0x04, tlv(0x30, tlv(0x02, byteArrayOf(1))))))
        assertNull(AttestationLevels.parse(tlv(0x30, ByteArray(0))))
    }

    @Test fun hashDoCertificadoEFormatoDoLog() {
        // SHA-256 de "abc" (vetor padrão FIPS 180-2)
        val hex = PackageSigning.sha256Hex("abc".toByteArray())
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex)
        val colon = PackageSigning.colonHex(hex)
        assertEquals("ba:78:16:bf", colon.take(11))
        // com os separadores, o filtro do log não mascara o hash inteiro
        assertEquals(colon, LabLog.scrub(colon))
        assertEquals("[oculto]", LabLog.scrub(hex))
        assertEquals("br.com.ebees.sentomaru.lab", PackageSigning.safeName("br.com.ebees.sentomaru.lab"))
        assertEquals("abc", PackageSigning.safeName("a b/c;"))
    }

    @Test fun linhaDeAtestacaoNaoELevadaPeloFiltroDoLog() {
        // "attestationSecurityLevel=TrustedEnvironment" tem 43 caracteres do alfabeto base64 e o scrub o mascarava (rodada local de 27/11).
        val line = "Atestação TEE chain=4 attLevel=TrustedEnvironment keyMintLevel=TrustedEnvironment attestationVersion=100 root16=cedb1cb6dc896ae5"
        assertEquals(line, LabLog.scrub(line))
    }
}
