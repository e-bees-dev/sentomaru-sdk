package br.com.ebees.sentomaru.sdk

import java.security.MessageDigest

/**
 * #833 (the Sentomaru operation-summary contract, v1): the summary of an operation WITHOUT an amount that the SDK shows on its
 * own confirmation screen and that the v3 transaction signature covers by hash, under the same v3 header as the payment summary
 * ([TransactionSummary], which does not change). Each profile is named by `kind`, always the first key of the canonical form, so
 * no profile's canonical form is ever another's or the payment one. The server rebuilds the profile the policy maps for the
 * operation; the app signs a profile only when the server lists it (`summaryKinds` of the transaction-key status).
 *
 * The fields are personal data. These types hold them for one call only: they never log, store or send them, and their
 * `toString` names no value. Nothing is checked at construction: an invalid summary has no canonical form, and the signer refuses
 * it ([TransactionError.SummaryInvalid]) before anything is shown or signed.
 */
sealed interface OperationSummary {
    /** The profile name, the first key of the canonical form. */
    val kind: String

    /** The fields as they are shown (text in NFC), or `null` when a field is out of its format. */
    fun normalized(): OperationSummary?

    /** The canonical UTF-8 bytes, or `null` when a field is out of its format. */
    fun canonical(): ByteArray?

    /** SHA-256 of [canonical] (what the v3 signature covers), or `null` when the summary is invalid. */
    fun hash(): ByteArray? = canonical()?.let { MessageDigest.getInstance("SHA-256").digest(it) }

    companion object {
        const val PIX_KEY_CHANGE = "pix_key_change"
        const val OPERATION_APPROVAL = "operation_approval"
        const val MAX_TEXT_LENGTH = 140
        const val MAX_KEY_LENGTH = 77

        internal fun json(vararg pairs: Pair<String, String?>): ByteArray =
            pairs.filter { it.second != null }.joinToString(",", "{", "}") { TransactionSummary.pair(it.first, it.second!!) }
                .toByteArray(Charsets.UTF_8)
    }
}

/** The DICT key types, as the DICT labels them (decision D4: no alias, nothing normalized). */
enum class PixKeyType(internal val format: Regex) {
    CPF(Regex("""\A[0-9]{11}\z""")),
    CNPJ(Regex("""\A[0-9A-Z]{12}[0-9]{2}\z""")),
    PHONE(Regex("""\A\+55[1-9][0-9][0-9]{8,9}\z""")),
    EMAIL(Regex("""\A[!-?A-~]{1,64}@[a-z0-9.-]{1,252}\z""")),
    EVP(Regex("""\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z"""));

    /** True when [key] is in the DICT format of this type (a CPF with dots, a phone without +55 or an upper-case e-mail is not). */
    fun accepts(key: String): Boolean {
        if (key.length !in 1..OperationSummary.MAX_KEY_LENGTH || !format.matches(key)) return false
        if (this != EMAIL) return true
        if (key.any { it in 'A'..'Z' }) return false
        val domain = key.substringAfter('@')
        return '.' in domain && ".." !in domain && domain.first() !in ".-" && domain.last() !in ".-"
    }

    /**
     * What the confirmation screen shows for the key (decision D2): CPF masked as on a PIX receipt (`***.456.789-**`) and the
     * random key with its first 8 and last 4 characters, because the attacker cannot choose those values; CNPJ and phone whole
     * and formatted; e-mail whole. The hash always covers the whole key. Null for a key out of the format.
     */
    fun display(key: String): String? {
        if (!accepts(key)) return null
        return when (this) {
            CPF -> "***.${key.substring(3, 6)}.${key.substring(6, 9)}-**"
            CNPJ -> "${key.substring(0, 2)}.${key.substring(2, 5)}.${key.substring(5, 8)}/${key.substring(8, 12)}-${key.substring(12)}"
            PHONE -> "+55 (${key.substring(3, 5)}) ${key.substring(5, key.length - 4)}-${key.takeLast(4)}"
            EMAIL -> key
            EVP -> key.take(8) + "-****-****-****-********" + key.takeLast(4)
        }
    }

    /** True when the screen hides part of the key (and says so). */
    val masked: Boolean get() = this == CPF || this == EVP
}

/** `pix_key_change`: the new PIX key. [holderName] is the holder the DICT returns for [newKey], never the user's profile name. */
class PixKeyChangeSummary @JvmOverloads constructor(
    val keyType: PixKeyType,
    /** The whole key in the DICT format of [keyType]; the screen masks it only as [PixKeyType.display] says. */
    val newKey: String,
    val holderName: String,
    val holderInstitution: String? = null,
) : OperationSummary {
    override val kind: String get() = OperationSummary.PIX_KEY_CHANGE

    override fun normalized(): PixKeyChangeSummary? {
        if (!keyType.accepts(newKey)) return null
        val name = TransactionSummary.text(holderName, OperationSummary.MAX_TEXT_LENGTH) ?: return null
        val institution = holderInstitution?.let { TransactionSummary.text(it, OperationSummary.MAX_TEXT_LENGTH) ?: return null }
        return PixKeyChangeSummary(keyType, newKey, name, institution)
    }

    override fun canonical(): ByteArray? = normalized()?.let {
        OperationSummary.json("kind" to kind, "keyType" to it.keyType.name, "newKey" to it.newKey, "holderName" to it.holderName,
            "holderInstitution" to it.holderInstitution)
    }

    override fun equals(other: Any?): Boolean = other is PixKeyChangeSummary && keyType == other.keyType && newKey == other.newKey &&
        holderName == other.holderName && holderInstitution == other.holderInstitution

    override fun hashCode(): Int = listOf(keyType, newKey, holderName, holderInstitution).hashCode()

    override fun toString(): String = "PixKeyChangeSummary(<redacted>)"
}

/**
 * `operation_approval`: an operation that changes state without an amount (completing a request, reviewing a proposal). [action]
 * is signed (`^[a-z][a-z0-9_]{0,63}$`); its label on the screen comes from [ConfirmationTexts.actionLabels] and is not signed.
 */
class OperationApprovalSummary @JvmOverloads constructor(
    val action: String,
    val subject: String,
    /** 1..64 printable ASCII characters without space. */
    val reference: String? = null,
    val counterpartyName: String? = null,
) : OperationSummary {
    override val kind: String get() = OperationSummary.OPERATION_APPROVAL

    override fun normalized(): OperationApprovalSummary? {
        if (!ACTION.matches(action)) return null
        val text = TransactionSummary.text(subject, OperationSummary.MAX_TEXT_LENGTH) ?: return null
        if (reference != null && !REFERENCE.matches(reference)) return null
        val counterparty = counterpartyName?.let { TransactionSummary.text(it, OperationSummary.MAX_TEXT_LENGTH) ?: return null }
        return OperationApprovalSummary(action, text, reference, counterparty)
    }

    override fun canonical(): ByteArray? = normalized()?.let {
        OperationSummary.json("kind" to kind, "action" to it.action, "subject" to it.subject, "reference" to it.reference,
            "counterpartyName" to it.counterpartyName)
    }

    override fun equals(other: Any?): Boolean = other is OperationApprovalSummary && action == other.action && subject == other.subject &&
        reference == other.reference && counterpartyName == other.counterpartyName

    override fun hashCode(): Int = listOf(action, subject, reference, counterpartyName).hashCode()

    override fun toString(): String = "OperationApprovalSummary(<redacted>)"

    private companion object {
        val ACTION = Regex("""\A[a-z][a-z0-9_]{0,63}\z""")
        val REFERENCE = Regex("""\A[!-~]{1,64}\z""")
    }
}
