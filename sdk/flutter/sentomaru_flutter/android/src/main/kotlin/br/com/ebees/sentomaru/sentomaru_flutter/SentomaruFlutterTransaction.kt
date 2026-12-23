package br.com.ebees.sentomaru.sentomaru_flutter

import br.com.ebees.sentomaru.core.SentomaruException
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel.Result
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * D-25 (Android): the Flutter methods `txKeyCreate`, `txKeyCommit`, `txKeyAbort`, `txSign`, `txConfirmAndSign`, `txIsEnrolled` and `txDiscard` of `SentomaruTransactionSigner`
 * in Dart, over the SDK's transaction signer; the same channel and the same closed error codes `Transaction:<CASE>` the iOS
 * plugin answers. Differences from iOS:
 *  - `txKeyCreate` needs the enrollment `challenge` (the key is attested by the platform) and returns the enrollment request
 *    body for `POST transaction-keys`, not a bare public key. The new key does not replace a key the server holds until the
 *    app calls `txKeyCommit` after the server's 201; `txKeyAbort` drops it and keeps the old one.
 *  - `txSign` shows `BiometricPrompt` with the key in a `CryptoObject` (the key works only after the person authenticates).
 *  - Without a foreground `FragmentActivity`, without enrolled biometrics or with an unavailable sensor the result is a typed
 *    error, never a signature. There is no path that signs without the prompt.
 * A signature proves a person who can unlock the device was present; it does not prove the person saw the value.
 *
 * Plan 44 F4 (issue 757): `txConfirmAndSign` shows the summary on the SDK's own protected screen and, only after the person
 * confirmed there, signs a v3 header over the body and the hash of the summary shown. The summary crosses the channel once,
 * as a map of strings, and is never stored or logged here. Two more closed codes: `Transaction:INVALID_SUMMARY` (a field out of
 * its format, nothing shown) and `Transaction:SCREEN_OBSCURED` (the confirm touch was covered, nothing signed, recoverable).
 *
 * #833: the summary map may carry `kind` (`pix_key_change` or `operation_approval`, the operation-summary contract); without it
 * it is the payment summary. An unknown kind is `Transaction:INVALID_SUMMARY` before anything is shown. The captions may carry
 * `keyTypeLabels` and `actionLabels`, maps of strings; every other caption is a string.
 */
class SentomaruFlutterTransaction internal constructor(
    private val port: () -> Port?,
    private val post: (Runnable) -> Unit,
    private val executor: ExecutorService = Executors.newSingleThreadExecutor(),
) {
    /** One signature outcome: exactly one of [onSigned] or [onError] is called, from any thread. */
    internal interface Port {
        fun isEnrolled(): Boolean
        fun discard()
        /** The server accepted the key made by [createKey]: it replaces the previous one. */
        fun commitKey()
        /** The server refused it (or the app gave up): the new key goes and the previous one stays. */
        fun abortKey()
        /** The enrollment request body (JSON bytes). Throws [SentomaruException] with an enrollment error. */
        fun createKey(challenge: Challenge, biometricOnly: Boolean, strongBox: Boolean): ByteArray
        fun sign(operationId: String, body: ByteArray, reason: String, cancelLabel: String, biometricOnly: Boolean,
                 onSigned: (String) -> Unit, onError: (String) -> Unit)
        /** Plan 44 F4: the SDK's confirmation screen, then the prompt, then a v3 header. Exactly one callback. */
        fun confirmAndSign(operationId: String, body: ByteArray, summary: Shown, texts: Map<String, Any>, reason: String,
                           cancelLabel: String, biometricOnly: Boolean, onSigned: (String) -> Unit, onError: (String) -> Unit)
    }

    /** One summary as Dart sends it: the payment [Summary] or a profile without an amount (#833). */
    internal sealed interface Shown

    /** The summary as Dart sends it; the SDK checks the formats (an invalid one is `Transaction:INVALID_SUMMARY`). */
    internal class Summary(val amount: String, val currency: String, val recipientName: String, val recipientKey: String,
                           val recipientInstitution: String?) : Shown {
        override fun toString(): String = "Summary(<redacted>)"
    }

    /** #833 `pix_key_change`; [keyType] is the DICT name as sent (`CPF`, `CNPJ`, `PHONE`, `EMAIL`, `EVP`), checked by the SDK. */
    internal class PixKeyChange(val keyType: String, val newKey: String, val holderName: String, val holderInstitution: String?) : Shown {
        override fun toString(): String = "PixKeyChange(<redacted>)"
    }

    /** #833 `operation_approval`. */
    internal class OperationApproval(val action: String, val subject: String, val reference: String?, val counterpartyName: String?) : Shown {
        override fun toString(): String = "OperationApproval(<redacted>)"
    }

    /** A `kind` no profile of this plugin knows: refused as an invalid summary, nothing shown. */
    internal object UnknownKind : Shown

    /** The server challenge as Dart sends it back (`challengeId`, `token`, `attestationChallenge`, `expiresAt`). */
    internal class Challenge(val id: String, val token: String, val attestationChallenge: ByteArray, val expiresAt: String)

    fun handles(method: String): Boolean = method in METHODS

    fun onMethodCall(call: MethodCall, result: Result) {
        val args = call.arguments as? Map<*, *>
        val task = Runnable {
            val p = port() ?: return@Runnable reply { result.error(NOT_INITIALIZED, "Sentomaru native client not initialized", null) }
            try {
                when (call.method) {
                    IS_ENROLLED -> ok(result, p.isEnrolled())
                    DISCARD -> { p.discard(); ok(result, null) }
                    KEY_COMMIT -> { p.commitKey(); ok(result, null) }
                    KEY_ABORT -> { p.abortKey(); ok(result, null) }
                    KEY_CREATE -> {
                        val challenge = challenge(args?.get("challenge"))
                        val flag = flag(args, "biometricOnly")
                        val strongBox = flag(args, "strongBox", default = false)
                        if (challenge == null || flag == null || strongBox == null) fail(result, INVALID_PARAMS)
                        else ok(result, p.createKey(challenge, flag, strongBox))
                    }
                    CONFIRM_AND_SIGN -> {
                        val operationId = args?.get("operationId") as? String
                        val body = args?.get("body") as? ByteArray
                        val biometricOnly = flag(args, "biometricOnly")
                        val summary = summary(args?.get("summary"))
                        val texts = texts(args?.get("texts"))
                        val reason = (args?.get("reason") as? String) ?: DEFAULT_REASON
                        val cancel = (args?.get("cancelLabel") as? String) ?: DEFAULT_CANCEL
                        if (operationId == null || body == null || biometricOnly == null || summary == null || texts == null) fail(result, INVALID_PARAMS)
                        else if (summary === UnknownKind) fail(result, INVALID_SUMMARY)
                        else p.confirmAndSign(operationId, body, summary, texts, reason, cancel, biometricOnly, { ok(result, it) }, { fail(result, it) })
                    }
                    else -> {
                        val operationId = args?.get("operationId") as? String
                        val body = args?.get("body") as? ByteArray
                        val biometricOnly = flag(args, "biometricOnly")
                        val reason = (args?.get("reason") as? String) ?: DEFAULT_REASON
                        val cancel = (args?.get("cancelLabel") as? String) ?: DEFAULT_CANCEL
                        if (operationId == null || body == null || biometricOnly == null) fail(result, INVALID_PARAMS)
                        else p.sign(operationId, body, reason, cancel, biometricOnly, { ok(result, it) }, { fail(result, it) })
                    }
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

    private fun ok(result: Result, value: Any?) = reply { result.success(value) }
    private fun fail(result: Result, code: String) = reply { result.error(code, code, null) }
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
        /** The captions of the confirmation screen Dart may replace (`ConfirmationTexts`); any other key is invalid. */
        val TEXT_KEYS = setOf("title", "amount", "recipient", "key", "institution", "confirm", "cancel",
            "pixKeyTitle", "keyType", "newKey", "holder", "maskedKeyNote", "approvalTitle", "action", "subject", "reference", "counterparty")
        /** #833: the captions that are maps (key type or action code to its label). */
        val LABEL_KEYS = setOf("keyTypeLabels", "actionLabels")
        const val INVALID_SUMMARY = "Transaction:INVALID_SUMMARY"
        const val NOT_INITIALIZED = "NotInitialized"
        const val CHANNEL_ERROR = "ChannelError"
        const val INVALID_PARAMS = "InvalidRequest:PARAMS"
        const val DEFAULT_REASON = "Confirmar a operação"
        const val DEFAULT_CANCEL = "Cancelar"

        /** A missing flag is [default]; a present non-boolean is invalid (null). */
        private fun flag(args: Map<*, *>?, key: String, default: Boolean = true): Boolean? {
            if (args == null || !args.containsKey(key) || args[key] == null) return default
            return args[key] as? Boolean
        }

        /** Required strings, optional institution; a present non-string is invalid (null). Formats are the SDK's to check. */
        private fun summary(raw: Any?): Shown? {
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
        private fun texts(raw: Any?): Map<String, Any>? {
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

        private fun challenge(raw: Any?): Challenge? {
            val m = raw as? Map<*, *> ?: return null
            return Challenge(
                m["challengeId"] as? String ?: return null, m["token"] as? String ?: return null,
                m["attestationChallenge"] as? ByteArray ?: return null, m["expiresAt"] as? String ?: return null,
            )
        }

        /** The SDK transaction error code as the closed code Dart's `SentomaruTransactionError` maps. */
        fun transactionCode(sdkCode: String): String = when (sdkCode) {
            "TxNotEnrolled" -> "Transaction:NOT_ENROLLED"
            "TxKeyInvalidated" -> "Transaction:KEY_INVALIDATED"
            "TxCancelled" -> "Transaction:CANCELLED"
            "TxLockedOut" -> "Transaction:LOCKED_OUT"
            "TxNoUserAuthentication" -> "Transaction:NO_USER_AUTHENTICATION"
            "TxUnavailable" -> "Transaction:UNAVAILABLE"
            "TxSigningFailed" -> "Transaction:SIGNING_FAILED"
            "TxSummaryInvalid" -> "Transaction:INVALID_SUMMARY"
            "TxScreenObscured" -> "Transaction:SCREEN_OBSCURED"
            else -> code(sdkCode)
        }

        /** Enrollment errors of the key itself: no installation grant is "no transaction key"; a key the platform will not make is unavailable. */
        fun code(sdkCode: String): String = when (sdkCode) {
            "EnrollmentRequired", "NotEnrolled" -> "Transaction:NOT_ENROLLED"
            "KeyInvalidated" -> "Transaction:KEY_INVALIDATED"
            "StrongBoxUnavailable", "KeyUnavailable" -> "Transaction:UNAVAILABLE"
            else -> sdkCode
        }
    }
}
