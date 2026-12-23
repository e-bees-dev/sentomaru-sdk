package br.com.ebees.sentomaru.hybrid

import androidx.fragment.app.FragmentActivity
import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.sdk.ConfirmationTexts
import br.com.ebees.sentomaru.sdk.OperationApprovalSummary
import br.com.ebees.sentomaru.sdk.PixKeyChangeSummary
import br.com.ebees.sentomaru.sdk.PixKeyType
import br.com.ebees.sentomaru.sdk.ProtectedTransactionConfirmation
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruTransactionSigner
import br.com.ebees.sentomaru.sdk.TransactionError
import br.com.ebees.sentomaru.sdk.TransactionKeyChallenge
import br.com.ebees.sentomaru.sdk.TransactionSummary
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * #840 (Android): the transaction-signature methods of the hybrid bridge (`txIsEnrolled`, `txDiscard`, `txKeyCreate`,
 * `txKeyCommit`, `txKeyAbort`, `txSign`, `txConfirmAndSign`; contract `androidExtensions`), over the SDK's
 * [SentomaruTransactionSigner]. The same rules and the same closed error codes `Transaction:<CASE>` as the Flutter plugin's
 * `SentomaruFlutterTransaction` (this is its port to a `BridgeCall`), which is the reference.
 *
 *  - There is no path that signs without the system prompt. Without a foreground [FragmentActivity] nothing is shown and
 *    nothing is signed (`Transaction:UNAVAILABLE`). w221-4: when the host HAS a foreground activity that is not a
 *    [FragmentActivity] (a Cordova host without an activity of its own), `txSign` and `txConfirmAndSign` answer the bridge code
 *    `NoActivity` with the message [NOT_FRAGMENT_ACTIVITY_MESSAGE] instead, before anything is shown: the app has to fix its
 *    activity, which "not now" (`UNAVAILABLE`) did not say.
 *  - `txConfirmAndSign` shows the summary on the SDK's protected screen and only after the person confirmed there signs a v3
 *    header over the body and the hash of the summary shown. The summary crosses the channel once, as a map of strings,
 *    and is never stored or logged here. A summary without `kind` is the payment one; `pix_key_change` and
 *    `operation_approval` are the profiles without an amount (contracts/api/operation-summary-v1.md); an unknown `kind` is
 *    `Transaction:INVALID_SUMMARY` before anything is shown.
 *  - A signature proves a person who can unlock the device was present; it does not prove the person read the screen.
 */
class HybridTransaction internal constructor(
    private val port: () -> Port?,
    private val post: (Runnable) -> Unit,
    private val executor: ExecutorService = Executors.newSingleThreadExecutor(),
) {
    /** One signature outcome: exactly one of `onSigned` or `onError` is called, from any thread. */
    internal interface Port {
        fun isEnrolled(): Boolean
        fun discard()
        fun commitKey()
        fun abortKey()
        /** The enrollment request body (JSON bytes). Throws [SentomaruException] with an enrollment error. */
        fun createKey(challenge: Challenge, biometricOnly: Boolean, strongBox: Boolean): ByteArray
        fun sign(operationId: String, body: ByteArray, reason: String, cancelLabel: String, biometricOnly: Boolean,
                 onSigned: (String) -> Unit, onError: (String) -> Unit)
        fun confirmAndSign(operationId: String, body: ByteArray, summary: Shown, texts: Map<String, Any>, reason: String,
                           cancelLabel: String, biometricOnly: Boolean, onSigned: (String) -> Unit, onError: (String) -> Unit)
        /** w221-4: true when the host has a foreground activity that is not a [FragmentActivity] (the prompt cannot run on it). */
        fun hostIsNotFragmentActivity(): Boolean = false
    }

    /** One summary as the layer sends it: the payment [Summary] or a profile without an amount. */
    internal sealed interface Shown

    internal class Summary(val amount: String, val currency: String, val recipientName: String, val recipientKey: String,
                           val recipientInstitution: String?) : Shown {
        override fun toString(): String = "Summary(<redacted>)"
    }

    /** [keyType] is the DICT name as sent (`CPF`, `CNPJ`, `PHONE`, `EMAIL`, `EVP`), checked by the SDK. */
    internal class PixKeyChange(val keyType: String, val newKey: String, val holderName: String, val holderInstitution: String?) : Shown {
        override fun toString(): String = "PixKeyChange(<redacted>)"
    }

    internal class OperationApproval(val action: String, val subject: String, val reference: String?, val counterpartyName: String?) : Shown {
        override fun toString(): String = "OperationApproval(<redacted>)"
    }

    /** A `kind` no profile of this build knows: refused as an invalid summary, nothing shown. */
    internal object UnknownKind : Shown

    /** The server challenge in the shape of `enroll`'s (`id`, `token`, `expiresAtEpochMs`, `attestationChallengeB64`). */
    internal class Challenge(val id: String, val token: String, val attestationChallenge: ByteArray, val expiresAt: Instant)

    fun handles(method: String): Boolean = method in METHODS

    fun onMethodCall(call: BridgeCall, result: BridgeResult) {
        val task = Runnable {
            val p = port() ?: return@Runnable reply { result.error(NOT_INITIALIZED, "Sentomaru native client not initialized", null) }
            try {
                when (call.method) {
                    IS_ENROLLED -> ok(result, p.isEnrolled())
                    DISCARD -> { p.discard(); ok(result, null) }
                    KEY_COMMIT -> { p.commitKey(); ok(result, null) }
                    KEY_ABORT -> { p.abortKey(); ok(result, null) }
                    KEY_CREATE -> {
                        val challenge = challenge(call.argument<Any>("challenge"))
                        val flag = flag(call, "biometricOnly")
                        val strongBox = flag(call, "strongBox", default = false)
                        if (challenge == null || flag == null || strongBox == null) fail(result, INVALID_PARAMS)
                        else ok(result, p.createKey(challenge, flag, strongBox))
                    }
                    CONFIRM_AND_SIGN -> {
                        val operationId = call.argument<Any>("operationId") as? String
                        val body = call.argument<Any>("body") as? ByteArray
                        val biometricOnly = flag(call, "biometricOnly")
                        val summary = summary(call.argument<Any>("summary"))
                        val texts = texts(call.argument<Any>("texts"))
                        val reason = reason(call)
                        val cancel = cancel(call)
                        if (operationId == null || body == null || biometricOnly == null || summary == null || texts == null ||
                            reason == null || cancel == null) fail(result, INVALID_PARAMS)
                        else if (summary === UnknownKind) fail(result, INVALID_SUMMARY)
                        else if (p.hostIsNotFragmentActivity()) notFragmentActivity(result)
                        else p.confirmAndSign(operationId, body, summary, texts, reason, cancel, biometricOnly, { ok(result, it) }, { fail(result, it) })
                    }
                    SIGN -> {
                        val operationId = call.argument<Any>("operationId") as? String
                        val body = call.argument<Any>("body") as? ByteArray
                        val biometricOnly = flag(call, "biometricOnly")
                        val reason = reason(call)
                        val cancel = cancel(call)
                        if (operationId == null || body == null || biometricOnly == null || reason == null || cancel == null) fail(result, INVALID_PARAMS)
                        else if (p.hostIsNotFragmentActivity()) notFragmentActivity(result)
                        else p.sign(operationId, body, reason, cancel, biometricOnly, { ok(result, it) }, { fail(result, it) })
                    }
                    else -> result.notImplemented()
                }
            } catch (e: SentomaruException) {
                fail(result, code(e.error.code))
            } catch (e: IllegalArgumentException) {
                fail(result, INVALID_PARAMS)
            } catch (e: Exception) {
                fail(result, CHANNEL_ERROR)
            }
        }
        try { executor.execute(task) } catch (_: RejectedExecutionException) {
            reply { result.error(CHANNEL_ERROR, "Sentomaru plugin detached", null) }
        }
    }

    fun shutdown() { executor.shutdownNow() }

    private fun ok(result: BridgeResult, value: Any?) = reply { result.success(value) }
    private fun fail(result: BridgeResult, code: String) = reply { result.error(code, code, null) }
    private fun notFragmentActivity(result: BridgeResult) = reply { result.error(NO_ACTIVITY, NOT_FRAGMENT_ACTIVITY_MESSAGE, null) }
    private fun reply(block: () -> Unit) = post(Runnable { block() })

    internal companion object {
        const val KEY_CREATE = "txKeyCreate"
        const val SIGN = "txSign"
        const val IS_ENROLLED = "txIsEnrolled"
        const val DISCARD = "txDiscard"
        const val KEY_COMMIT = "txKeyCommit"
        const val KEY_ABORT = "txKeyAbort"
        const val CONFIRM_AND_SIGN = "txConfirmAndSign"
        val METHODS = setOf(KEY_CREATE, SIGN, IS_ENROLLED, DISCARD, KEY_COMMIT, KEY_ABORT, CONFIRM_AND_SIGN)
        /** The captions of the confirmation screen the layer may replace (`ConfirmationTexts`); any other key is invalid. */
        val TEXT_KEYS = setOf("title", "amount", "recipient", "key", "institution", "confirm", "cancel",
            "pixKeyTitle", "keyType", "newKey", "holder", "maskedKeyNote", "approvalTitle", "action", "subject", "reference", "counterparty")
        /** The captions that are maps (key type or action code to its label). */
        val LABEL_KEYS = setOf("keyTypeLabels", "actionLabels")
        const val INVALID_SUMMARY = "Transaction:INVALID_SUMMARY"
        const val UNAVAILABLE = "Transaction:UNAVAILABLE"
        /** The bridge code (contract `bridgeErrorCodes`) of a host whose activity cannot show the prompt (w221-4). */
        const val NO_ACTIVITY = "NoActivity"
        const val NOT_FRAGMENT_ACTIVITY_MESSAGE =
            "The foreground activity is not an androidx FragmentActivity: the transaction prompt cannot be shown on it"
        const val NOT_INITIALIZED = "NotInitialized"
        const val CHANNEL_ERROR = "ChannelError"
        const val INVALID_PARAMS = "InvalidRequest:PARAMS"
        const val DEFAULT_REASON = "Confirmar a operação"
        const val DEFAULT_CANCEL = "Cancelar"

        /** A missing flag is [default]; a present non-boolean is invalid (null). */
        private fun flag(call: BridgeCall, key: String, default: Boolean = true): Boolean? {
            val v = call.argument<Any>(key) ?: return default
            return v as? Boolean
        }

        /** Absent is the default caption; a present non-string is invalid (null). */
        private fun reason(call: BridgeCall): String? = when (val v = call.argument<Any>("reason")) { null -> DEFAULT_REASON; is String -> v; else -> null }
        private fun cancel(call: BridgeCall): String? = when (val v = call.argument<Any>("cancelLabel")) { null -> DEFAULT_CANCEL; is String -> v; else -> null }

        /** Required strings, optional institution; a present non-string is invalid (null). Formats are the SDK's to check. */
        fun summary(raw: Any?): Shown? {
            val m = raw as? Map<*, *> ?: return null
            fun optional(key: String): String? = m[key]?.let { it as? String ?: return null }
            for (key in listOf("recipientInstitution", "holderInstitution", "reference", "counterpartyName")) {
                if (m[key] != null && m[key] !is String) return null
            }
            return when (val kind = m["kind"]) {
                null -> Summary(
                    m["amount"] as? String ?: return null, m["currency"] as? String ?: return null,
                    m["recipientName"] as? String ?: return null, m["recipientKey"] as? String ?: return null,
                    optional("recipientInstitution"),
                )
                "pix_key_change" -> PixKeyChange(
                    m["keyType"] as? String ?: return null, m["newKey"] as? String ?: return null,
                    m["holderName"] as? String ?: return null, optional("holderInstitution"),
                )
                "operation_approval" -> OperationApproval(
                    m["action"] as? String ?: return null, m["subject"] as? String ?: return null,
                    optional("reference"), optional("counterpartyName"),
                )
                is String -> UnknownKind
                else -> null
            }
        }

        /**
         * Absent = the SDK's Portuguese captions; present = a map of the [TEXT_KEYS] to non-empty strings and of the [LABEL_KEYS]
         * to maps of non-empty strings.
         */
        fun texts(raw: Any?): Map<String, Any>? {
            if (raw == null) return emptyMap()
            val m = raw as? Map<*, *> ?: return null
            val out = HashMap<String, Any>()
            for ((k, v) in m) {
                if (k !is String) return null
                if (k in LABEL_KEYS) {
                    val labels = v as? Map<*, *> ?: return null
                    val copy = HashMap<String, String>()
                    for ((code, label) in labels) {
                        if (code !is String || label !is String || label.isBlank()) return null
                        copy[code] = label
                    }
                    out[k] = copy
                } else {
                    if (k !in TEXT_KEYS || v !is String || v.isBlank()) return null
                    out[k] = v
                }
            }
            return out
        }

        /** The challenge of `enroll`'s shape; null when a field is missing or of the wrong type (never a partial one). */
        fun challenge(raw: Any?): Challenge? {
            val m = raw as? Map<*, *> ?: return null
            val expires = (m["expiresAtEpochMs"] as? Number)?.toLong() ?: return null
            val attestation = try { Base64.getDecoder().decode(m["attestationChallengeB64"] as? String ?: return null) }
            catch (_: IllegalArgumentException) { return null }
            return Challenge(m["id"] as? String ?: return null, m["token"] as? String ?: return null, attestation, Instant.ofEpochMilli(expires))
        }

        /** The SDK transaction error code as the closed code the layers' `TransactionError` maps. */
        fun transactionCode(sdkCode: String): String = when (sdkCode) {
            "TxNotEnrolled" -> "Transaction:NOT_ENROLLED"
            "TxKeyInvalidated" -> "Transaction:KEY_INVALIDATED"
            "TxCancelled" -> "Transaction:CANCELLED"
            "TxLockedOut" -> "Transaction:LOCKED_OUT"
            "TxNoUserAuthentication" -> "Transaction:NO_USER_AUTHENTICATION"
            "TxUnavailable" -> UNAVAILABLE
            "TxSigningFailed" -> "Transaction:SIGNING_FAILED"
            "TxSummaryInvalid" -> INVALID_SUMMARY
            "TxScreenObscured" -> "Transaction:SCREEN_OBSCURED"
            else -> code(sdkCode)
        }

        /** Enrollment errors of the key itself: no installation grant is "no transaction key"; a key the platform will not make is unavailable. */
        fun code(sdkCode: String): String = when (sdkCode) {
            "EnrollmentRequired", "NotEnrolled" -> "Transaction:NOT_ENROLLED"
            "KeyInvalidated" -> "Transaction:KEY_INVALIDATED"
            "StrongBoxUnavailable", "KeyUnavailable" -> UNAVAILABLE
            else -> sdkCode
        }

        /** The SDK's defaults, each replaced by the caption the layer sent for it. */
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

/** The real [HybridTransaction.Port]: the SDK signer plus the system prompt on the foreground activity. */
internal class AndroidHybridTransactionPort(
    client: SentomaruClient,
    private val activity: () -> FragmentActivity?,
    /** w221-4: the host's foreground activity of any kind (null = the layer does not say), to tell "none" from "not a FragmentActivity". */
    private val hostActivity: () -> android.app.Activity? = { null },
    private val signer: SentomaruTransactionSigner = SentomaruTransactionSigner(client),
) : HybridTransaction.Port {
    override fun hostIsNotFragmentActivity(): Boolean = activity() == null && hostActivity() != null

    override fun isEnrolled(): Boolean = signer.isEnrolled()
    override fun discard() = signer.discard()
    override fun commitKey() = signer.commitEnrollment()
    override fun abortKey() = signer.abortEnrollment()

    override fun createKey(challenge: HybridTransaction.Challenge, biometricOnly: Boolean, strongBox: Boolean): ByteArray =
        signer.prepareEnrollment(TransactionKeyChallenge(challenge.id, challenge.token, challenge.attestationChallenge, challenge.expiresAt), strongBox, biometricOnly)

    override fun sign(operationId: String, body: ByteArray, reason: String, cancelLabel: String, biometricOnly: Boolean,
                      onSigned: (String) -> Unit, onError: (String) -> Unit) {
        val authenticator = HybridBiometricPromptAuthenticator(activity, reason, cancelLabel, biometricOnly)
        try {
            signer.sign(operationId, body, authenticator, onSigned) { onError(HybridTransaction.transactionCode(it.code)) }
        } catch (e: IllegalArgumentException) {
            onError(HybridTransaction.INVALID_PARAMS)
        }
    }

    override fun confirmAndSign(operationId: String, body: ByteArray, summary: HybridTransaction.Shown, texts: Map<String, Any>,
                                reason: String, cancelLabel: String, biometricOnly: Boolean,
                                onSigned: (String) -> Unit, onError: (String) -> Unit) {
        val host = activity() ?: return onError(HybridTransaction.UNAVAILABLE)
        val authenticator = HybridBiometricPromptAuthenticator(activity, reason, cancelLabel, biometricOnly)
        val screen = ProtectedTransactionConfirmation(host, HybridTransaction.confirmationTexts(texts))
        val failed: (TransactionError) -> Unit = { onError(HybridTransaction.transactionCode(it.code)) }
        try {
            when (summary) {
                is HybridTransaction.Summary -> signer.confirmAndSign(operationId, body,
                    TransactionSummary(summary.amount, summary.currency, summary.recipientName, summary.recipientKey, summary.recipientInstitution),
                    screen, authenticator, onSigned, failed)
                is HybridTransaction.PixKeyChange -> {
                    val type = PixKeyType.entries.firstOrNull { it.name == summary.keyType }
                        ?: return onError(HybridTransaction.INVALID_SUMMARY)
                    signer.confirmAndSign(operationId, body,
                        PixKeyChangeSummary(type, summary.newKey, summary.holderName, summary.holderInstitution),
                        screen, authenticator, onSigned, failed)
                }
                is HybridTransaction.OperationApproval -> signer.confirmAndSign(operationId, body,
                    OperationApprovalSummary(summary.action, summary.subject, summary.reference, summary.counterpartyName),
                    screen, authenticator, onSigned, failed)
                HybridTransaction.UnknownKind -> onError(HybridTransaction.INVALID_SUMMARY)
            }
        } catch (e: IllegalArgumentException) {
            onError(HybridTransaction.INVALID_PARAMS)
        }
    }
}
