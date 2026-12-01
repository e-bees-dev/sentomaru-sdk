package br.com.ebees.sentomaru.lab

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/** Falha do próprio laboratório (configuração, ambiente recusado, passo sem pré-requisito). O código vai para o log. */
class LabFailure(val code: String) : Exception(code)

/** Leitor mínimo de JSON plano (só membros de texto): a configuração e a resposta do desafio são objetos planos. */
object LabJson {
    private val MEMBER = Regex("\"([A-Za-z0-9_]{1,64})\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"")

    fun strings(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (m in MEMBER.findAll(text)) if (m.groupValues[1] !in out) out[m.groupValues[1]] = unescape(m.groupValues[2])
        return out
    }

    /** O membro `code` de uma recusa do servidor, só se for um token curto (nunca texto livre). */
    fun serverCode(body: String?): String? {
        val code = body?.let { strings(it)["code"] } ?: return null
        return code.takeIf { Regex("[A-Za-z0-9_:.-]{1,60}").matches(it) }
    }

    private fun unescape(s: String): String {
        if (!s.contains('\\')) return s
        val sb = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c != '\\' || i + 1 >= s.length) { sb.append(c); i++; continue }
            when (val n = s[i + 1]) {
                'n' -> sb.append('\n')
                't' -> sb.append('\t')
                'r' -> sb.append('\r')
                'u' -> if (i + 6 <= s.length) { sb.append(s.substring(i + 2, i + 6).toInt(16).toChar()); i += 4 } else sb.append(n)
                else -> sb.append(n)
            }
            i += 2
        }
        return sb.toString()
    }
}

/**
 * Configuração local do laboratório (`lab-config.json`, fora do repositório). Só HML: [requireHml] recusa qualquer outro
 * ambiente antes de o SDK ser criado. Mesmos campos do lab nativo Android (`sdk/android/lab`).
 */
/** As rotas de reatestação do backend do lab (https, host dentro de `allowedHost`; o SDK recusa o resto) e o intervalo mínimo opcional. */
class LabReattestRoutes(val challengeUrl: String, val submitUrl: String, val minIntervalSeconds: Long? = null) {
    override fun toString(): String = "LabReattestRoutes(valores omitidos)"
}

class LabConfig(
    val organization: String, val app: String, val environment: String,
    val enrollmentUrl: String, val allowedHost: String, val challengeUrl: String,
    val labBase: String, val demoUser: String, val operation: String, val signedUrl: String,
    /** SHA-256 (64 hex) do certificado que assina o app e que o escopo aceita. Opcional: sem ele as operações normais com sinais vão sem `expectedSignerDigests`. */
    val expectedSignerDigest: String? = null,
    /** As duas rotas de reatestação do consumidor (só Android, K8). Opcionais: sem elas o lab não liga a reatestação. */
    val reattest: LabReattestRoutes? = null,
) {
    /** `.../installations` sem o último segmento: base das rotas de sessão. */
    val sessionsBase: String get() = enrollmentUrl.removeSuffix("/installations")
    val renewalUrl: String get() = "$sessionsBase/sessions"

    /** Recusa tudo que não for HML e a configuração de exemplo, antes de qualquer chamada ao SDK ou à rede. */
    fun requireHml() {
        if (environment != HML) throw LabFailure(REFUSED_ENVIRONMENT)
        val urls = listOf(enrollmentUrl, challengeUrl, labBase, signedUrl)
        if (urls.any { it.contains("/prod/") || it.contains("//prod.") || it.contains("-prod.") }) throw LabFailure(REFUSED_ENVIRONMENT)
        if (allowedHost.endsWith(".example") || urls.any { it.contains(".example") }) throw LabFailure("config-de-exemplo")
    }

    companion object {
        const val HML = "hml"
        const val REFUSED_ENVIRONMENT = "RECUSADO-ambiente-nao-hml"

        private val REQUIRED = listOf("organization", "app", "environment", "enrollmentUrl", "allowedHost", "challengeUrl", "labBase")

        fun parse(json: String): LabConfig {
            val m = LabJson.strings(json)
            val missing = REQUIRED.filter { m[it].isNullOrBlank() }
            if (missing.isNotEmpty()) throw LabFailure("config-sem-" + missing.joinToString(","))
            val labBase = m.getValue("labBase").trimEnd('/')
            val rc = m["reattestChallengeUrl"]?.takeIf { it.isNotBlank() }
            val rs = m["reattestSubmitUrl"]?.takeIf { it.isNotBlank() }
            if ((rc == null) != (rs == null)) throw LabFailure("config-reatestacao-incompleta")
            val routes = if (rc != null && rs != null) LabReattestRoutes(rc, rs, m["reattestMinIntervalSeconds"]?.toLongOrNull()?.takeIf { it > 0 }) else null
            return LabConfig(
                m.getValue("organization"), m.getValue("app"), m.getValue("environment"),
                m.getValue("enrollmentUrl"), m.getValue("allowedHost"), m.getValue("challengeUrl"), labBase,
                m["demoUser"]?.takeIf { it.isNotBlank() } ?: "lab",
                m["operation"]?.takeIf { it.isNotBlank() } ?: "lab_basica",
                m["signedUrl"]?.takeIf { it.isNotBlank() } ?: "$labBase/basica",
                m["expectedSignerDigest"]?.lowercase()?.takeIf { d -> d.length == 64 && d.all { it in '0'..'9' || it in 'a'..'f' } },
                routes,
            )
        }
    }

    override fun toString(): String = "LabConfig(valores omitidos)"
}

/** `2026-11-26T18:00:00Z` ou com fração e `+00:00`/`Z`: instante em milissegundos, ou null. Sem `java.time` (commonMain). */
internal fun parseInstantMs(text: String): Long? {
    val m = Regex("^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})(?:\\.(\\d{1,9}))?(Z|[+-]\\d{2}:\\d{2})$").matchEntire(text) ?: return null
    val (y, mo, d, h, mi, s) = m.destructured
    val frac = m.groupValues[7].padEnd(3, '0').take(3).toLong()
    val year = y.toInt(); val month = mo.toInt(); val day = d.toInt()
    if (month !in 1..12 || day !in 1..31 || h.toInt() > 23 || mi.toInt() > 59 || s.toInt() > 60) return null
    // dias desde 1970-01-01 (algoritmo civil de Howard Hinnant)
    val yy = if (month <= 2) year - 1 else year
    val era = (if (yy >= 0) yy else yy - 399) / 400
    val yoe = yy - era * 400
    val doy = (153 * (month + (if (month > 2) -3 else 9)) + 2) / 5 + day - 1
    val doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
    val days = era.toLong() * 146097 + doe - 719468
    var offset = 0L
    val z = m.groupValues[8]
    if (z != "Z") offset = (z.substring(1, 3).toLong() * 60 + z.substring(4, 6).toLong()) * 60_000 * (if (z[0] == '-') -1 else 1)
    return days * 86_400_000 + h.toLong() * 3_600_000 + mi.toLong() * 60_000 + s.toLong() * 1000 + frac - offset
}

/** Resposta de `POST challengeUrl` → objeto. Uma string nunca é desafio válido (14.3 a). Nenhum valor sai em [toString]. */
class LabChallenge(val id: String, val token: String, val attestationChallenge: ByteArray, val expiresAtEpochMs: Long) {
    override fun toString(): String = "LabChallenge(valores omitidos)"

    companion object {
        @OptIn(ExperimentalEncodingApi::class)
        fun fromResponse(json: String): LabChallenge {
            val m = LabJson.strings(json)
            val id = m["challengeId"]; val token = m["challenge"]; val att = m["attestationChallenge"]; val exp = m["expiresAt"]
            if (id == null || token == null || att == null || exp == null) throw LabFailure("desafio-incompleto")
            val expires = parseInstantMs(exp) ?: throw LabFailure("desafio-expiracao-invalida")
            val bytes = try { Base64.decode(att) } catch (_: IllegalArgumentException) { throw LabFailure("desafio-invalido") }
            return LabChallenge(id, token, bytes, expires)
        }
    }
}

/**
 * Log do laboratório: uma linha por botão, `<botão> OK|ERRO <código>|HTTP <status> [detalhe curto]`. Só nomes e resultados.
 * [scrub] é a rede de segurança: mesmo que um detalhe traga um valor secreto por engano, ele não chega ao log.
 */
class LabLog(private val sink: (String) -> Unit, private val smokeSink: (String) -> Unit = {}, private val maxVisible: Int = 40) {
    private val lines = ArrayList<String>()
    private var total = 0
    var onChange: (() -> Unit)? = null

    fun line(button: String, outcome: String, detail: String = "") {
        val text = scrub(if (detail.isEmpty()) "$button $outcome" else "$button $outcome $detail")
        sink("$TAG $text")
        lines.add(text); total++
        while (lines.size > 400) lines.removeAt(0)
        onChange?.invoke()
    }

    /** Linha do protocolo da fumaça D22; só o nome do método e o resultado. */
    fun smoke(line: String) = smokeSink(scrub(line))

    fun visible(): List<String> = lines.takeLast(maxVisible).toList()

    /** Marca a posição atual; [since] devolve as linhas escritas depois dela (para o resumo de um roteiro). */
    fun mark(): Int = total
    fun since(mark: Int): List<String> = lines.drop((mark - (total - lines.size)).coerceAtLeast(0)).toList()

    companion object {
        const val TAG = "SentomaruLab"
        const val SMOKE_TAG = "SentomaruSmoke"
        private val UUID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        private val BEARER = Regex("(?i)bearer\\s+\\S+")
        private val LONG_TOKEN = Regex("[A-Za-z0-9+/_=-]{40,}")

        /** Troca por `[oculto]` UUIDs (sessionId, keyId), `Bearer ...` e qualquer sequência longa de base64/hex (chave, assinatura, desafio, token). */
        private val STEP_OUTCOME = Regex("^(.*?)\\s(ERRO|N/A|Unimplemented)(?:\\s|$)")

        /**
         * Resultado de um roteiro a partir das linhas dele: `ERRO` se algum passo está em ERRO (lista os passos), senão `OK`; sempre conta
         * os `N/A` (e o `Unimplemented`, que é o que o KMP registra onde a plataforma não tem o recurso).
         */
        fun summary(lines: List<String>): Pair<String, String> {
            val erros = ArrayList<String>(); var na = 0
            for (l in lines) {
                val m = STEP_OUTCOME.find(l) ?: continue
                // "Assinar para outro host" termina em ERRO <código> quando o SDK recusa antes de assinar: esperado; só "inesperado" é erro.
                if (m.groupValues[1] == "Assinar para outro host" && !l.contains("inesperado")) continue
                if (m.groupValues[2] == "ERRO") erros.add(m.groupValues[1]) else na++
            }
            return if (erros.isEmpty()) "OK" to "N/A=$na" else "ERRO" to "passos em ERRO: ${erros.joinToString(", ")}; N/A=$na"
        }

        fun scrub(text: String): String = text.replace(BEARER, "[oculto]").replace(UUID, "[oculto]").replace(LONG_TOKEN, "[oculto]")
    }
}
