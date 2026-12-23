package br.com.ebees.sentomaru.sentomaru_flutter

import androidx.fragment.app.FragmentActivity
import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.sdk.ConfirmationTexts
import br.com.ebees.sentomaru.sdk.OperationApprovalSummary
import br.com.ebees.sentomaru.sdk.PixKeyChangeSummary
import br.com.ebees.sentomaru.sdk.PixKeyType
import br.com.ebees.sentomaru.sdk.ProtectedTransactionConfirmation
import br.com.ebees.sentomaru.sdk.TransactionKeyChallenge
import br.com.ebees.sentomaru.sdk.TransactionSummary
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruTransactionSigner
import br.com.ebees.sentomaru.sdk.TransactionError
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException

/** The real [SentomaruFlutterTransaction.Port]: the SDK signer plus the system prompt on the foreground activity. */
internal class AndroidTransactionPort(
    private val client: SentomaruClient,
    private val activity: () -> FragmentActivity?,
    private val signer: SentomaruTransactionSigner = SentomaruTransactionSigner(client),
) : SentomaruFlutterTransaction.Port {
    override fun isEnrolled(): Boolean = signer.isEnrolled()

    override fun discard() = signer.discard()

    override fun commitKey() = signer.commitEnrollment()

    override fun abortKey() = signer.abortEnrollment()

    override fun createKey(challenge: SentomaruFlutterTransaction.Challenge, biometricOnly: Boolean, strongBox: Boolean): ByteArray {
        val expires: Instant = try { OffsetDateTime.parse(challenge.expiresAt).toInstant() }
        catch (_: DateTimeParseException) { throw IllegalArgumentException("expiresAt") }
        val sdkChallenge = TransactionKeyChallenge(challenge.id, challenge.token, challenge.attestationChallenge, expires)
        return signer.prepareEnrollment(sdkChallenge, strongBox, biometricOnly)
    }

    override fun sign(operationId: String, body: ByteArray, reason: String, cancelLabel: String, biometricOnly: Boolean,
                      onSigned: (String) -> Unit, onError: (String) -> Unit) {
        val authenticator = BiometricPromptAuthenticator(activity, reason, cancelLabel, biometricOnly)
        try {
            signer.sign(operationId, body, authenticator, onSigned) { onError(SentomaruFlutterTransaction.transactionCode(it.code)) }
        } catch (e: IllegalArgumentException) {
            onError(SentomaruFlutterTransaction.INVALID_PARAMS)
        }
    }

    /**
     * Plan 44 F4: the SDK's own protected screen ([ProtectedTransactionConfirmation]) over the foreground activity, then the
     * same prompt as [sign]. Without a foreground activity nothing is shown and nothing is signed (`Transaction:UNAVAILABLE`).
     */
    override fun confirmAndSign(operationId: String, body: ByteArray, summary: SentomaruFlutterTransaction.Shown,
                                texts: Map<String, Any>, reason: String, cancelLabel: String, biometricOnly: Boolean,
                                onSigned: (String) -> Unit, onError: (String) -> Unit) {
        val host = activity() ?: return onError(UNAVAILABLE)
        val authenticator = BiometricPromptAuthenticator(activity, reason, cancelLabel, biometricOnly)
        val screen = ProtectedTransactionConfirmation(host, confirmationTexts(texts))
        val failed: (TransactionError) -> Unit = { onError(SentomaruFlutterTransaction.transactionCode(it.code)) }
        try {
            when (summary) {
                is SentomaruFlutterTransaction.Summary -> signer.confirmAndSign(operationId, body,
                    TransactionSummary(summary.amount, summary.currency, summary.recipientName, summary.recipientKey, summary.recipientInstitution),
                    screen, authenticator, onSigned, failed)
                is SentomaruFlutterTransaction.PixKeyChange -> {
                    val type = PixKeyType.entries.firstOrNull { it.name == summary.keyType }
                        ?: return onError(SentomaruFlutterTransaction.INVALID_SUMMARY)
                    signer.confirmAndSign(operationId, body,
                        PixKeyChangeSummary(type, summary.newKey, summary.holderName, summary.holderInstitution),
                        screen, authenticator, onSigned, failed)
                }
                is SentomaruFlutterTransaction.OperationApproval -> signer.confirmAndSign(operationId, body,
                    OperationApprovalSummary(summary.action, summary.subject, summary.reference, summary.counterpartyName),
                    screen, authenticator, onSigned, failed)
                SentomaruFlutterTransaction.UnknownKind -> onError(SentomaruFlutterTransaction.INVALID_SUMMARY)
            }
        } catch (e: IllegalArgumentException) {
            onError(SentomaruFlutterTransaction.INVALID_PARAMS)
        }
    }

    internal companion object {
        const val UNAVAILABLE = "Transaction:UNAVAILABLE"

        /** The SDK's defaults, each replaced by the caption Dart sent for it. */
        fun confirmationTexts(texts: Map<String, Any>): ConfirmationTexts {
            val d = ConfirmationTexts()
            fun text(key: String, default: String) = texts[key] as? String ?: default
            @Suppress("UNCHECKED_CAST")
            fun labels(key: String) = texts[key] as? Map<String, String> ?: emptyMap()
            // A key type label replaces only its own default; one for an unknown type is ignored.
            val keyTypeLabels = d.keyTypeLabels + labels("keyTypeLabels").mapNotNull { (k, v) ->
                PixKeyType.entries.firstOrNull { it.name == k }?.let { it to v }
            }
            return ConfirmationTexts(
                title = text("title", d.title), amount = text("amount", d.amount), recipient = text("recipient", d.recipient),
                key = text("key", d.key), institution = text("institution", d.institution),
                confirm = text("confirm", d.confirm), cancel = text("cancel", d.cancel),
                pixKeyTitle = text("pixKeyTitle", d.pixKeyTitle), keyType = text("keyType", d.keyType), keyTypeLabels = keyTypeLabels,
                newKey = text("newKey", d.newKey), holder = text("holder", d.holder), maskedKeyNote = text("maskedKeyNote", d.maskedKeyNote),
                approvalTitle = text("approvalTitle", d.approvalTitle), action = text("action", d.action), subject = text("subject", d.subject),
                reference = text("reference", d.reference), counterparty = text("counterparty", d.counterparty),
                actionLabels = labels("actionLabels"),
            )
        }
    }
}
