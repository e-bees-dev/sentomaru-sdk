package br.com.ebees.sentomaru.sdk

/**
 * #638: what a refusal of the mobile gate means (contract gate-refusals-v1). Classifier and texts only: no
 * retry and no UI here. Never carries a policy reason code or the raw body.
 *
 * [type] and [retry] are the closed names of the contract (`suspended`, `policyDenied`, …; `reattest_once`, …).
 */
data class SentomaruRefusal(
    val type: String,
    val retry: String,
    val httpStatus: Int,
    val serverCode: String? = null,
    val challengeKind: String? = null,
    val retryAfterSeconds: Int? = null,
    val suspendedUntil: String? = null,
) {
    /** `SM-H<status>`, or `SM-CLK` for a wrong device clock. */
    val supportCode: String get() = if (type == "txClockSkew") "SM-CLK" else "SM-H$httpStatus"

    /** The default text: pt-BR for `pt*`, English otherwise; a non-blank entry of [overrides] for [type] replaces it. */
    fun message(locale: String? = "pt-BR", overrides: Map<String, String> = emptyMap()): String {
        overrides[type]?.takeIf { it.isNotBlank() }?.let { return it }
        val texts = if (locale?.startsWith("pt", ignoreCase = true) == true) SentomaruRefusalTable.textsPt else SentomaruRefusalTable.textsEn
        return (if (type == "challenge") texts["challenge:$challengeKind"] else null) ?: texts.getValue(type)
    }

    companion object {
        private val kind = Regex("[a-z0-9_]{1,32}")
        private val reason = Regex("[A-Z][A-Z0-9_]{2,63}")
        private val closed = Regex("[A-Za-z][A-Za-z0-9_-]{1,63}")

        /**
         * Null when the response is not a refusal (status below 400, or no code and a status that means nothing alone).
         * A challenge with kind `presence_signature` (#641, contract v1.25) is presenceRequired. [presenceExpected]: the operation needs a
         * presence signature and went without one; a challenge with no kind is then also presenceRequired (server older than v1.25).
         * An unknown code is `unknown`; this never throws. [body] is the response text.
         */
        @JvmStatic
        fun fromResponse(statusCode: Int, body: String?, route: String? = null, retryAfterHeader: String? = null, presenceExpected: Boolean = false): SentomaruRefusal? {
            if (statusCode < 400) return null
            val text = body?.takeIf { it.length <= 8192 && it.trimStart().startsWith("{") }.orEmpty()
            fun string(name: String) = Regex("\"$name\"\\s*:\\s*\"([^\"\\\\]{1,128})\"").find(text)?.groupValues?.get(1)
            val wait = (retryAfterHeader?.toIntOrNull() ?: Regex("\"retryAfterSeconds\"\\s*:\\s*([0-9]{1,6})").find(text)?.groupValues?.get(1)?.toInt())
                ?.takeIf { it in 0..86400 }
            fun retryOf(type: String) = SentomaruRefusalTable.retry.getValue(type)
            val raw = string("code") ?: string("error")
            if (raw == null) {
                val type = SentomaruRefusalTable.statusOnly[statusCode.toString()] ?: return null
                return SentomaruRefusal(type, retryOf(type), statusCode, retryAfterSeconds = wait)
            }
            val path = route?.substringBefore('?')?.trimEnd('/')?.lowercase()
            var type = SentomaruRefusalTable.routeRules.firstOrNull { it.first == raw && path?.endsWith(it.second) == true }?.third
                ?: SentomaruRefusalTable.codes[raw]
            var serverCode = raw.takeIf { closed.matches(it) }
            if (type == null && statusCode == 403 && reason.matches(raw)) {
                type = SentomaruRefusalTable.reasonPrefixes.entries.firstOrNull { raw.startsWith(it.key) }?.value ?: "policyDenied"
                serverCode = "policy-denied"
            }
            var result = type ?: "unknown"
            var retry = retryOf(result)
            var challenge: String? = null
            if (raw == "challenge-required") {
                challenge = string("challengeKind")?.takeIf { kind.matches(it) }
                if (challenge == "step_up") {
                    result = "stepUpRequired"
                    retry = retryOf(result)
                } else if (challenge == "app_update") {
                    result = "updateRequired"
                    retry = retryOf(result)
                } else if (challenge == "presence_signature" || (challenge == null && presenceExpected)) {
                    result = "presenceRequired"
                    retry = retryOf(result)
                } else {
                    retry = SentomaruRefusalTable.challengeRetry[challenge] ?: retry
                }
            }
            return SentomaruRefusal(result, retry, statusCode, serverCode, challenge, wait, string("suspendedUntil"))
        }
    }
}
