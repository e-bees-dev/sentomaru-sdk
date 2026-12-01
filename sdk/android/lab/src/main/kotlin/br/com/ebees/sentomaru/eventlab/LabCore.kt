package br.com.ebees.sentomaru.eventlab

import java.util.Base64

/** Falha do próprio laboratório (configuração, ambiente recusado, passo sem pré-requisito). O código vai para o log. */
class LabFailure(val code: String) : Exception(code)

/** Leitor mínimo de JSON plano (só membros de texto): a configuração e a resposta do desafio são objetos planos. */
object LabJson {
    private val MEMBER = Regex("\"([A-Za-z0-9_]{1,64})\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"")

    fun strings(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (m in MEMBER.findAll(text)) out.putIfAbsent(m.groupValues[1], unescape(m.groupValues[2]))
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
                'n' -> sb.append('\n'); 't' -> sb.append('\t'); 'r' -> sb.append('\r')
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
 * ambiente antes de o SDK ser criado.
 */
class LabConfig(
    val organization: String, val app: String, val environment: String,
    val enrollmentUrl: String, val allowedHost: String, val challengeUrl: String,
    val labBase: String, val demoUser: String, val operation: String, val signedUrl: String,
) {
    /** `.../installations` sem o último segmento: base das rotas de sessão e de reatestação. */
    val sessionsBase: String get() = enrollmentUrl.removeSuffix("/installations")
    val renewalUrl: String get() = "$sessionsBase/sessions"
    val reattestationChallengeUrl: String get() = "$sessionsBase/reattestations/challenges"
    val reattestationSubmitUrl: String get() = "$sessionsBase/reattestations"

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
            return LabConfig(
                m.getValue("organization"), m.getValue("app"), m.getValue("environment"),
                m.getValue("enrollmentUrl"), m.getValue("allowedHost"), m.getValue("challengeUrl"), labBase,
                m["demoUser"]?.takeIf { it.isNotBlank() } ?: "lab",
                m["operation"]?.takeIf { it.isNotBlank() } ?: "lab_basica",
                m["signedUrl"]?.takeIf { it.isNotBlank() } ?: "$labBase/basica",
            )
        }
    }

    override fun toString(): String = "LabConfig(valores omitidos)"
}

/** Desafio de enroll: SEMPRE um objeto (nunca uma string), como o bridge nativo exige. Nenhum valor sai em [toString]. */
class LabChallenge(val id: String, val token: String, val attestationChallengeB64: String, val expiresAtEpochMs: Long) {
    override fun toString(): String = "LabChallenge(valores omitidos)"

    companion object {
        /** Resposta de `POST challengeUrl`: `challengeId`→id, `challenge`→token, `attestationChallenge`, `expiresAt`. */
        fun fromResponse(json: String): LabChallenge {
            val m = LabJson.strings(json)
            val id = m["challengeId"]; val token = m["challenge"]; val att = m["attestationChallenge"]; val exp = m["expiresAt"]
            if (id == null || token == null || att == null || exp == null) throw LabFailure("desafio-incompleto")
            // O servidor (.NET DateTimeOffset) devolve `+00:00` e fração de 7 dígitos; `Instant.parse` só aceita `Z` até o Android 12 (API 31/32).
            val expires = try { java.time.OffsetDateTime.parse(exp).toInstant().toEpochMilli() } catch (_: Exception) { throw LabFailure("desafio-expiracao-invalida") }
            try { Base64.getDecoder().decode(att) } catch (_: IllegalArgumentException) { throw LabFailure("desafio-invalido") }
            return LabChallenge(id, token, att, expires)
        }
    }
}

/**
 * Log do laboratório: uma linha por botão, `<botão> OK|ERRO <código>|HTTP <status> [detalhe curto]`. Só nomes e resultados.
 * [scrub] é a rede de segurança: mesmo que um detalhe traga um valor secreto por engano, ele não chega ao logcat nem ao arquivo.
 */
class LabLog(
    private val logcat: (String) -> Unit,
    private val persist: (String) -> Unit,
    private val smokeSink: (String) -> Unit = {},
    private val now: () -> String = { "" },
    private val maxVisible: Int = 40,
) {
    private val lines = ArrayList<String>()
    private var total = 0
    @Volatile var onChange: (() -> Unit)? = null

    fun line(button: String, outcome: String, detail: String = "") {
        val text = scrub(if (detail.isEmpty()) "$button $outcome" else "$button $outcome $detail")
        logcat(text)
        persist(now().let { if (it.isEmpty()) "" else "$it " } + "SentomaruLab " + text)
        synchronized(lines) { lines.add(text); total++; while (lines.size > 400) lines.removeAt(0) }
        onChange?.invoke()
    }

    /** Linha do protocolo da fumaça D22 (`SentomaruSmoke`); só o nome do método e o resultado. */
    fun smoke(line: String) = smokeSink(scrub(line))

    /** Marca a posição atual; [since] devolve as linhas escritas depois dela (para o resumo de um roteiro). */
    fun mark(): Int = synchronized(lines) { total }

    fun since(mark: Int): List<String> = synchronized(lines) {
        val dropped = total - lines.size
        lines.drop((mark - dropped).coerceAtLeast(0)).toList()
    }

    fun visible(): List<String> = synchronized(lines) { lines.takeLast(maxVisible).toList() }

    companion object {
        const val TAG = "SentomaruLab"
        const val SMOKE_TAG = "SentomaruSmoke"
        private val UUID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        private val BEARER = Regex("(?i)bearer\\s+\\S+")
        private val LONG_TOKEN = Regex("[A-Za-z0-9+/_=-]{40,}")

        /** Troca por `[oculto]` UUIDs (sessionId, keyId), `Bearer ...` e qualquer sequência longa de base64/hex (chave, assinatura, desafio, token). */
        private val STEP_OUTCOME = Regex("^(.*?)\\s(ERRO|N/A)(?:\\s|$)")

        /** Resultado de um roteiro a partir das linhas dele: `ERRO` se algum passo está em ERRO (lista os passos), senão `OK`; sempre conta os `N/A`. */
        fun summary(lines: List<String>): Pair<String, String> {
            val erros = ArrayList<String>(); var na = 0
            for (l in lines) {
                val m = STEP_OUTCOME.find(l) ?: continue
                // "Assinar para outro host" termina em ERRO HostNotAllowed quando o SDK recusa, que é o resultado esperado.
                if (m.groupValues[1] == "Assinar para outro host" && l.contains("HostNotAllowed", ignoreCase = true)) continue
                if (m.groupValues[2] == "ERRO") erros.add(m.groupValues[1]) else na++
            }
            return if (erros.isEmpty()) "OK" to "N/A=$na" else "ERRO" to "passos em ERRO: ${erros.joinToString(", ")}; N/A=$na"
        }

        fun scrub(text: String): String =
            text.replace(BEARER, "[oculto]").replace(UUID, "[oculto]").replace(LONG_TOKEN, "[oculto]")
    }
}

/** Argumentos de lançamento: `labauto` (roteiro completo) e `labpolicy` (roteiro e eventos das políticas) e `labteto` (ensaio do teto: 1 avaliação de `teto_ensaio`). */
enum class LaunchMode {
    NONE, AUTO, POLICY, CAP_REHEARSAL;

    companion object {
        fun from(flag: (String) -> Boolean): LaunchMode = when {
            flag("labpolicy") -> POLICY
            flag("labauto") -> AUTO
            flag("labteto") -> CAP_REHEARSAL
            else -> NONE
        }
    }
}
