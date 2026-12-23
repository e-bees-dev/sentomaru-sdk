package br.com.ebees.sentomaru.sdk

import java.security.MessageDigest
import java.text.Normalizer

/**
 * Plan 44 F4 (G27; the Sentomaru transaction-summary contract, v1): the summary the SDK shows on its own confirmation screen
 * and that the v3 transaction signature covers by hash. The Kotlin twin of the server's `TransactionSummary` and of the Swift
 * `TransactionSummary`: a closed list of fields, each with a fixed format, and one canonical form (a JSON object, keys in fixed
 * order, no whitespace, UTF-8, text in Unicode NFC, only `"` and `\` escaped).
 *
 * The fields are personal data of the recipient. This type holds them for one call only: it never logs, stores or sends them,
 * and its [toString] names no value. Only the SHA-256 of the canonical bytes leaves the device, in the v3 header.
 *
 * Nothing is checked at construction: an invalid summary has no [canonical] form, and the signer refuses it
 * ([TransactionError.SummaryInvalid]) before anything is shown or signed.
 */
class TransactionSummary @JvmOverloads constructor(
    /** Two decimals, no sign, no leading zero: `1250.00`. Shown exactly as given (never reformatted): what is shown is what is signed. */
    val amount: String,
    /** ISO 4217, upper case: `BRL`. */
    val currency: String,
    val recipientName: String,
    /** The full key (e-mail, phone, CPF/CNPJ, random key): never masked, decision Q-F4-1. */
    val recipientKey: String,
    val recipientInstitution: String? = null,
) {
    /** The fields as they are shown (text in NFC), or `null` when a field is out of its format. */
    fun normalized(): TransactionSummary? {
        if (!isAmount(amount) || !isCurrency(currency) || !isKey(recipientKey)) return null
        val name = text(recipientName, MAX_NAME_LENGTH) ?: return null
        val institution = recipientInstitution?.let { text(it, MAX_INSTITUTION_LENGTH) ?: return null }
        return TransactionSummary(amount, currency, name, recipientKey, institution)
    }

    /** The canonical UTF-8 bytes, or `null` when a field is out of its format. */
    fun canonical(): ByteArray? {
        val n = normalized() ?: return null
        val json = StringBuilder("{")
            .append(pair("amount", n.amount)).append(',')
            .append(pair("currency", n.currency)).append(',')
            .append(pair("recipientName", n.recipientName)).append(',')
            .append(pair("recipientKey", n.recipientKey))
        n.recipientInstitution?.let { json.append(',').append(pair("recipientInstitution", it)) }
        return json.append('}').toString().toByteArray(Charsets.UTF_8)
    }

    /** SHA-256 of [canonical] (what the v3 signature covers), or `null` when the summary is invalid. */
    fun hash(): ByteArray? = canonical()?.let { MessageDigest.getInstance("SHA-256").digest(it) }

    override fun equals(other: Any?): Boolean = other is TransactionSummary && amount == other.amount &&
        currency == other.currency && recipientName == other.recipientName && recipientKey == other.recipientKey &&
        recipientInstitution == other.recipientInstitution

    override fun hashCode(): Int = listOf(amount, currency, recipientName, recipientKey, recipientInstitution).hashCode()

    /** Never the values: a summary that reaches a log must not carry the recipient's data. */
    override fun toString(): String = "TransactionSummary(<redacted>)"

    companion object {
        const val MAX_NAME_LENGTH = 140
        const val MAX_KEY_LENGTH = 77
        const val MAX_INSTITUTION_LENGTH = 140

        private val AMOUNT = Regex("""\A(0|[1-9][0-9]{0,11})\.[0-9]{2}\z""")
        private val CURRENCY = Regex("""\A[A-Z]{3}\z""")

        internal fun isAmount(value: String) = AMOUNT.matches(value)
        internal fun isCurrency(value: String) = CURRENCY.matches(value)

        /** 1..77 printable ASCII characters without space (`!`..`~`). */
        internal fun isKey(value: String) = value.length in 1..MAX_KEY_LENGTH && value.all { it in '!'..'~' }

        /**
         * NFC; 1..[max] code points; no control, format, line or paragraph separator, no unpaired surrogate; no space separator
         * at either end. Unassigned code points are NOT refused: the table changes with each platform's Unicode version (the
         * server and the Swift SDK follow the same rule).
         */
        internal fun text(value: String, max: Int): String? {
            val normalized = Normalizer.normalize(value, Normalizer.Form.NFC)
            val count = normalized.codePointCount(0, normalized.length)
            if (count !in 1..max) return null
            var i = 0
            var first = -1
            var last = -1
            while (i < normalized.length) {
                val cp = normalized.codePointAt(i)
                when (Character.getType(cp).toByte()) {
                    Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                    Character.SURROGATE -> return null
                }
                if (first < 0) first = cp
                last = cp
                i += Character.charCount(cp)
            }
            if (Character.getType(first).toByte() == Character.SPACE_SEPARATOR ||
                Character.getType(last).toByte() == Character.SPACE_SEPARATOR) return null
            return normalized
        }

        internal fun pair(key: String, value: String) =
            "\"" + key + "\":\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    }
}
