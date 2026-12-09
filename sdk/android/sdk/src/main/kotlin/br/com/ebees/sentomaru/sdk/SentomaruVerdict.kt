package br.com.ebees.sentomaru.sdk

/** What the app does next. */
enum class SentomaruOutcome(val wire: String) {
    ALLOW("allow"), CHALLENGE("challenge"), STEP_UP("stepUp"), REBIND("rebind"), REENROLL("reenroll"),
    RETRY_LATER("retryLater"), BLOCK("block"), UNSUPPORTED("unsupported"), UPDATE("update"),
}

/**
 * One reading of every Sentomaru answer: the HTTP answer of the gate or the stable error code of this SDK.
 * Only the server answer decides: local signals and rules in observe mode never change the outcome.
 * No retry, navigation or UI here.
 *
 * [type] is the closed name used for the text and the reason (null on [SentomaruOutcome.ALLOW]); [retry] is the
 * recommended action (`none`, `user`, `rebind`, `renew_once`, `resign_once`, `fresh_signals_once`, `reattest_once`, `after_wait`).
 */
data class SentomaruVerdict(
    val outcome: SentomaruOutcome,
    val type: String?,
    val retry: String,
    val refusal: SentomaruRefusal? = null,
) {
    /** The default text, or null when allowed. The app may replace it per [type]. */
    fun message(locale: String? = "pt-BR", overrides: Map<String, String> = emptyMap()): String? {
        val kind = type ?: return null
        return (refusal ?: SentomaruRefusal(kind, retry, 0)).message(locale, overrides)
    }

    companion object {
        private fun outcome(wire: String) = SentomaruOutcome.entries.first { it.wire == wire }

        /** Null when the response says nothing about Sentomaru (4xx or 5xx without a known shape): the app's own error. */
        @JvmStatic
        fun fromResponse(statusCode: Int, body: String?, route: String? = null, retryAfterHeader: String? = null, presenceExpected: Boolean = false): SentomaruVerdict? {
            if (statusCode < 400) return SentomaruVerdict(SentomaruOutcome.ALLOW, null, "none")
            val refusal = SentomaruRefusal.fromResponse(statusCode, body, route, retryAfterHeader, presenceExpected) ?: return null
            return SentomaruVerdict(outcome(SentomaruRefusalTable.outcomes.getValue(refusal.type)), refusal.type, refusal.retry, refusal)
        }

        /**
         * For a failed enrollment, renewal or signature: [code] is the stable code (`ServerRejected:SUSPENDED`).
         * Null for a cancel or a mistake of the app; a code this version does not know blocks without retry.
         */
        @JvmStatic
        fun fromErrorCode(code: String): SentomaruVerdict? {
            val table = SentomaruRefusalTable.localCodes
            val key = listOf(code, code.substringBefore(':')).firstOrNull { it in table }
            val (outcome, type) = if (key == null) "block" to "unknown" else table[key] ?: return null
            return SentomaruVerdict(outcome(outcome), type, SentomaruRefusalTable.retry.getValue(type))
        }
    }
}
