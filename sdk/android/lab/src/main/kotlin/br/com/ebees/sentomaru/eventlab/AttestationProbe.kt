package br.com.ebees.sentomaru.eventlab

/**
 * Leitor mínimo (DER) do início da extensão de atestação do Android Key Attestation (OID 1.3.6.1.4.1.11129.2.1.17):
 * `KeyDescription ::= SEQUENCE { attestationVersion INTEGER, attestationSecurityLevel ENUMERATED, keyMintVersion INTEGER,
 * keyMintSecurityLevel ENUMERATED, ... }`. Só esses quatro campos saem; nada do desafio nem da chave.
 */
class AttestationLevels(val attestationVersion: Int, val attestationSecurityLevel: Int, val keyMintVersion: Int, val keyMintSecurityLevel: Int) {
    val attestationLevelName: String get() = levelName(attestationSecurityLevel)
    val keyMintLevelName: String get() = levelName(keyMintSecurityLevel)

    companion object {
        const val EXTENSION_OID = "1.3.6.1.4.1.11129.2.1.17"

        fun levelName(level: Int) = when (level) { 0 -> "Software"; 1 -> "TrustedEnvironment"; 2 -> "StrongBox"; else -> "Desconhecido" }

        /** [extensionValue]: o que `X509Certificate.getExtensionValue` devolve (OCTET STRING que embrulha a extensão). Nulo se não for o formato esperado. */
        fun parse(extensionValue: ByteArray): AttestationLevels? = try {
            val outer = Der.read(extensionValue, 0)
            if (outer.tag != 0x04) null else {
                val seq = Der.read(outer.content, 0)
                if (seq.tag != 0x30) null else {
                    var pos = 0
                    val items = ArrayList<Der>()
                    while (items.size < 4 && pos < seq.content.size) { val d = Der.read(seq.content, pos); items.add(d); pos = d.end }
                    if (items.size < 4 || items[0].tag != 0x02 || items[1].tag != 0x0A || items[2].tag != 0x02 || items[3].tag != 0x0A) null
                    else AttestationLevels(items[0].int(), items[1].int(), items[2].int(), items[3].int())
                }
            }
        } catch (_: RuntimeException) { null }
    }

    /** Um elemento DER (tag, conteúdo, posição do fim). Só comprimentos de até 2 bytes (suficiente para a extensão). */
    class Der(val tag: Int, val content: ByteArray, val end: Int) {
        fun int(): Int { var v = 0; for (b in content) v = (v shl 8) or (b.toInt() and 0xFF); return v }

        companion object {
            fun read(b: ByteArray, start: Int): Der {
                val tag = b[start].toInt() and 0xFF
                var len = b[start + 1].toInt() and 0xFF
                var pos = start + 2
                if (len and 0x80 != 0) {
                    val n = len and 0x7F
                    require(n in 1..2) { "comprimento DER nao suportado" }
                    len = 0
                    repeat(n) { len = (len shl 8) or (b[pos++].toInt() and 0xFF) }
                }
                require(pos + len <= b.size) { "DER truncado" }
                return Der(tag, b.copyOfRange(pos, pos + len), pos + len)
            }
        }
    }
}
