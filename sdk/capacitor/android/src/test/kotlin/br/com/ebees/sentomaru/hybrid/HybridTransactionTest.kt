package br.com.ebees.sentomaru.hybrid

import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.sdk.EnrollmentError
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * #840 (Android): the bridge side of `SentomaruTransactionSigner` for the hybrid layers (port of the Flutter plugin's test). Failure classes: a call before `initialize`, a
 * malformed argument reaching the SDK, an SDK error under a code the layer does not map, a signature reported when the prompt
 * failed, work on the caller's thread, and a missing flag silently turning the strong-biometric default off. The prompt
 * itself, the Keystore and the signature are the SDK's and the device's, not tested here.
 */
class HybridTransactionTest {
    private class Call(override val method: String, val args: Map<String, Any?>?) : BridgeCall {
        @Suppress("UNCHECKED_CAST") override fun <T> argument(key: String): T? = args?.get(key) as T?
    }

    private class Recorder : BridgeResult {
        val done = CountDownLatch(1)
        @Volatile var value: Any? = null
        @Volatile var error: String? = null
        @Volatile var message: String? = null
        @Volatile var replies = 0
        override fun success(value: Any?) { this.value = value; replies++; done.countDown() }
        override fun error(code: String, message: String?, details: Any?) { error = code; this.message = message; replies++; done.countDown() }
        override fun notImplemented() { error = "notImplemented"; replies++; done.countDown() }
        fun await() = assertTrue("no reply", done.await(5, TimeUnit.SECONDS))
    }

    private class FakePort(var enrolled: Boolean = true, var failure: Throwable? = null) : HybridTransaction.Port {
        @Volatile var thread: Thread? = null
        var challenge: HybridTransaction.Challenge? = null
        var biometricOnly: Boolean? = null
        var strongBox: Boolean? = null
        var signed: List<Any?>? = null
        var signOutcome: (((String) -> Unit, (String) -> Unit) -> Unit) = { ok, _ -> ok("sentomaru-tx-v1.n.s") }
        var discarded = false
        val lifecycle = mutableListOf<String>()
        override fun commitKey() { thread = Thread.currentThread(); failure?.let { throw it }; lifecycle += "commit" }
        override fun abortKey() { thread = Thread.currentThread(); lifecycle += "abort" }
        override fun isEnrolled(): Boolean { thread = Thread.currentThread(); failure?.let { throw it }; return enrolled }
        override fun discard() { thread = Thread.currentThread(); discarded = true }
        var notFragmentActivity = false
        override fun hostIsNotFragmentActivity(): Boolean = notFragmentActivity
        override fun createKey(challenge: HybridTransaction.Challenge, biometricOnly: Boolean, strongBox: Boolean): ByteArray {
            thread = Thread.currentThread(); failure?.let { throw it }
            this.challenge = challenge; this.biometricOnly = biometricOnly; this.strongBox = strongBox
            return "{}".toByteArray()
        }
        override fun sign(operationId: String, body: ByteArray, reason: String, cancelLabel: String, biometricOnly: Boolean,
                          onSigned: (String) -> Unit, onError: (String) -> Unit) {
            thread = Thread.currentThread()
            signed = listOf(operationId, body, reason, cancelLabel, biometricOnly)
            signOutcome(onSigned, onError)
        }
        var confirmed: List<Any?>? = null
        var confirmOutcome: (((String) -> Unit, (String) -> Unit) -> Unit) = { ok, _ -> ok("sentomaru-tx-v3.n.t.h.s") }
        override fun confirmAndSign(operationId: String, body: ByteArray, summary: HybridTransaction.Shown,
                                    texts: Map<String, Any>, reason: String, cancelLabel: String, biometricOnly: Boolean,
                                    onSigned: (String) -> Unit, onError: (String) -> Unit) {
            thread = Thread.currentThread()
            confirmed = listOf(operationId, body, summary, texts, reason, cancelLabel, biometricOnly)
            confirmOutcome(onSigned, onError)
        }
    }

    private val summaryMap = mapOf<String, Any?>(
        "amount" to "12.34", "currency" to "BRL", "recipientName" to "Favorecido Fictício", "recipientKey" to "lab@exemplo.invalid",
    )

    private val challengeMap = mapOf(
        "id" to "11111111-1111-4111-8111-111111111111", "token" to "11111111-1111-4111-8111-111111111111",
        "attestationChallengeB64" to java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 7 }), "expiresAtEpochMs" to 1_793_786_700_000L,
    )

    private fun run(port: HybridTransaction.Port?, method: String, args: Map<String, Any?>?): Recorder {
        val plugin = HybridTransaction({ port }, { it.run() })
        val r = Recorder()
        plugin.onMethodCall(Call(method, args), r)
        r.await()
        plugin.shutdown()
        return r
    }

    /** w221-4 (Cordova Android): a host activity that is not a FragmentActivity is named, not "not now"; nothing is shown or signed. */
    @Test
    fun aHostThatIsNotAFragmentActivityAnswersNoActivityBeforeAnythingIsShown() {
        val summary = mapOf("kind" to "operation_approval", "action" to "demand_completion", "subject" to "Demanda 4821")
        for ((method, args) in listOf(
            "txSign" to mapOf("operationId" to "op-1", "body" to ByteArray(0)),
            "txConfirmAndSign" to mapOf("operationId" to "op-1", "body" to ByteArray(0), "summary" to summary),
        )) {
            val port = FakePort().apply { notFragmentActivity = true }
            val r = run(port, method, args)
            assertEquals(method, "NoActivity", r.error)
            assertEquals(method, HybridTransaction.NOT_FRAGMENT_ACTIVITY_MESSAGE, r.message)
            assertEquals(method, null, port.signed)
            assertEquals(method, null, port.confirmed)
        }
        // The arguments are still checked first, and the key methods need no activity.
        assertEquals("InvalidRequest:PARAMS", run(FakePort().apply { notFragmentActivity = true }, "txSign", mapOf("operationId" to "op-1")).error)
        assertEquals(true, run(FakePort().apply { notFragmentActivity = true }, "txIsEnrolled", null).value)
    }

    @Test
    fun handlesExactlyTheSevenMethods() {
        val plugin = HybridTransaction({ null }, { it.run() })
        for (m in listOf("txKeyCreate", "txSign", "txIsEnrolled", "txDiscard", "txKeyCommit", "txKeyAbort", "txConfirmAndSign")) assertTrue(m, plugin.handles(m))
        for (m in listOf("sign", "offlineSeal", "txSignX", "")) assertFalse(m, plugin.handles(m))
        plugin.shutdown()
    }

    @Test
    fun beforeInitializeEveryMethodIsNotInitialized() {
        for (m in listOf("txKeyCreate", "txSign", "txIsEnrolled", "txDiscard", "txKeyCommit", "txKeyAbort", "txConfirmAndSign")) {
            assertEquals(m, "NotInitialized", run(null, m, mapOf("operationId" to "x", "body" to ByteArray(0), "challenge" to challengeMap, "summary" to summaryMap)).error)
        }
    }

    @Test
    fun isEnrolledAndDiscardRunOffTheCallerThread() {
        val port = FakePort(enrolled = false)
        assertEquals(false, run(port, "txIsEnrolled", null).value)
        assertNotNull(port.thread); assertTrue(port.thread !== Thread.currentThread())
        val r = run(port, "txDiscard", null)
        assertNull(r.error); assertNull(r.value); assertTrue(port.discarded)
    }

    @Test
    fun commitAndAbortReachThePortAndReplyWithNothing() {
        val port = FakePort()
        for (m in listOf("txKeyCommit", "txKeyAbort")) { val r = run(port, m, null); assertNull(r.error); assertNull(r.value) }
        assertEquals(listOf("commit", "abort"), port.lifecycle)
        assertEquals("Transaction:NOT_ENROLLED", run(FakePort(failure = SentomaruException(EnrollmentError.EnrollmentRequired())), "txKeyCommit", null).error)
    }

    @Test
    fun keyCreateDefaultsToStrongBiometricAndNoStrongBox() {
        val port = FakePort()
        val r = run(port, "txKeyCreate", mapOf("challenge" to challengeMap))
        assertArrayEquals("{}".toByteArray(), r.value as ByteArray)
        assertEquals(true, port.biometricOnly)
        assertEquals(false, port.strongBox)
        assertEquals("11111111-1111-4111-8111-111111111111", port.challenge!!.token)
        assertEquals(32, port.challenge!!.attestationChallenge.size)
    }

    @Test
    fun keyCreateHonoursExplicitFlagsAndRefusesNonBooleans() {
        val port = FakePort()
        run(port, "txKeyCreate", mapOf("challenge" to challengeMap, "biometricOnly" to false, "strongBox" to true))
        assertEquals(false, port.biometricOnly); assertEquals(true, port.strongBox)
        val bad = FakePort()
        assertEquals("InvalidRequest:PARAMS", run(bad, "txKeyCreate", mapOf("challenge" to challengeMap, "biometricOnly" to "false")).error)
        assertEquals("InvalidRequest:PARAMS", run(bad, "txKeyCreate", mapOf("challenge" to challengeMap, "strongBox" to 1)).error)
        assertNull(bad.challenge)
    }

    @Test
    fun keyCreateNeedsACompleteChallenge() {
        val port = FakePort()
        assertEquals("InvalidRequest:PARAMS", run(port, "txKeyCreate", null).error)
        assertEquals("InvalidRequest:PARAMS", run(port, "txKeyCreate", mapOf("biometricOnly" to true)).error)
        for (missing in challengeMap.keys) {
            val partial = challengeMap - missing
            assertEquals(missing, "InvalidRequest:PARAMS", run(port, "txKeyCreate", mapOf("challenge" to partial)).error)
        }
        assertEquals("InvalidRequest:PARAMS", run(port, "txKeyCreate", mapOf("challenge" to challengeMap + ("token" to 5))).error)
        assertNull(port.challenge)
    }

    @Test
    fun signPassesTheArgumentsAndReturnsTheHeaderValue() {
        val port = FakePort()
        val body = byteArrayOf(1, 2, 3)
        val r = run(port, "txSign", mapOf("operationId" to "op-0123456789abcdef", "body" to body, "reason" to "Pagar", "cancelLabel" to "Voltar", "biometricOnly" to false))
        assertEquals("sentomaru-tx-v1.n.s", r.value)
        assertEquals(listOf("op-0123456789abcdef", body, "Pagar", "Voltar", false), port.signed)
    }

    @Test
    fun signDefaultsAreStrongBiometricAndFixedTexts() {
        val port = FakePort()
        run(port, "txSign", mapOf("operationId" to "op", "body" to ByteArray(0)))
        val s = port.signed!!
        assertEquals(true, s[4]); assertEquals("Confirmar a operação", s[2]); assertEquals("Cancelar", s[3])
    }

    @Test
    fun signRefusesMissingOrWrongTypedArgumentsBeforeTheSdk() {
        val port = FakePort()
        for (args in listOf(null, mapOf("body" to ByteArray(0)), mapOf("operationId" to "op"),
            mapOf("operationId" to "op", "body" to "text"), mapOf("operationId" to 5, "body" to ByteArray(0)),
            mapOf("operationId" to "op", "body" to ByteArray(0), "biometricOnly" to "yes"))) {
            assertEquals(args.toString(), "InvalidRequest:PARAMS", run(port, "txSign", args).error)
        }
        assertNull(port.signed)
    }

    @Test
    fun everyPromptFailureIsItsTypedErrorAndNeverASignature() {
        val codes = mapOf(
            "TxNotEnrolled" to "Transaction:NOT_ENROLLED", "TxKeyInvalidated" to "Transaction:KEY_INVALIDATED",
            "TxCancelled" to "Transaction:CANCELLED", "TxLockedOut" to "Transaction:LOCKED_OUT",
            "TxNoUserAuthentication" to "Transaction:NO_USER_AUTHENTICATION", "TxUnavailable" to "Transaction:UNAVAILABLE",
            "TxSigningFailed" to "Transaction:SIGNING_FAILED",
        )
        for ((sdk, channel) in codes) {
            assertEquals(channel, HybridTransaction.transactionCode(sdk))
            val port = FakePort().apply { signOutcome = { _, err -> err(HybridTransaction.transactionCode(sdk)) } }
            val r = run(port, "txSign", mapOf("operationId" to "op", "body" to ByteArray(0)))
            assertEquals(channel, r.error); assertNull(r.value)
        }
    }

    @Test
    fun anErrorFromTheSdkReachesTheLayerUnderItsCode() {
        for ((sdk, channel) in mapOf(
            "EnrollmentRequired" to "Transaction:NOT_ENROLLED", "NotEnrolled" to "Transaction:NOT_ENROLLED",
            "KeyInvalidated" to "Transaction:KEY_INVALIDATED", "StrongBoxUnavailable" to "Transaction:UNAVAILABLE",
            "KeyUnavailable" to "Transaction:UNAVAILABLE",
        )) assertEquals(sdk, channel, HybridTransaction.code(sdk))
        val port = FakePort(failure = SentomaruException(EnrollmentError.StrongBoxUnavailable()))
        assertEquals("Transaction:UNAVAILABLE", run(port, "txKeyCreate", mapOf("challenge" to challengeMap)).error)
        assertEquals("Transaction:NOT_ENROLLED", run(FakePort(failure = SentomaruException(EnrollmentError.EnrollmentRequired())), "txIsEnrolled", null).error)
    }

    @Test
    fun anUnexpectedFailureIsAChannelErrorNotACrashAndNotASuccess() {
        val r = run(FakePort(failure = IllegalStateException("boom")), "txIsEnrolled", null)
        assertEquals("ChannelError", r.error); assertNull(r.value)
        assertEquals("InvalidRequest:PARAMS", run(FakePort(failure = IllegalArgumentException("challenge")), "txKeyCreate", mapOf("challenge" to challengeMap)).error)
    }

    @Test
    fun aCallAfterShutdownIsAnErrorReply() {
        val plugin = HybridTransaction({ FakePort() }, { it.run() })
        plugin.shutdown()
        val r = Recorder()
        plugin.onMethodCall(Call("txIsEnrolled", null), r)
        r.await()
        assertEquals("ChannelError", r.error); assertEquals(1, r.replies)
    }

    @Test
    fun theReplyIsPostedOnTheMainHandler() {
        val posted = ArrayList<Runnable>()
        val plugin = HybridTransaction({ FakePort() }, { posted += it })
        val r = Recorder()
        plugin.onMethodCall(Call("txIsEnrolled", null), r)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (posted.isEmpty() && System.nanoTime() < deadline) Thread.sleep(5)
        assertEquals(0, r.replies)
        posted.forEach { it.run() }
        assertEquals(1, r.replies)
        plugin.shutdown()
    }

    // ---- Plan 44 F4 (issue 757): txConfirmAndSign

    @Test
    fun confirmAndSignPassesSummaryTextsAndDefaultsAndReturnsTheV3Header() {
        val port = FakePort()
        val r = run(port, "txConfirmAndSign", mapOf("operationId" to "op-1", "body" to "{}".toByteArray(),
            "summary" to summaryMap + ("recipientInstitution" to "Banco Fictício"), "texts" to mapOf("confirm" to "Confirm")))
        assertEquals("sentomaru-tx-v3.n.t.h.s", r.value)
        val (op, _, summary, texts, reason, cancel, biometricOnly) = port.confirmed!!.let { Seven(it) }
        assertEquals("op-1", op)
        summary as HybridTransaction.Summary
        assertEquals(listOf("12.34", "BRL", "Favorecido Fictício", "lab@exemplo.invalid", "Banco Fictício"),
            listOf(summary.amount, summary.currency, summary.recipientName, summary.recipientKey, summary.recipientInstitution))
        assertEquals(mapOf("confirm" to "Confirm"), texts)
        assertEquals(HybridTransaction.DEFAULT_REASON, reason)
        assertEquals(HybridTransaction.DEFAULT_CANCEL, cancel)
        assertEquals(true, biometricOnly) // strong biometric unless the layer says otherwise
        assertFalse("the summary never appears in a log line", summary.toString().contains("Favorecido"))
    }

    @Test
    fun confirmAndSignRefusesAMalformedSummaryOrTextsBeforeTheSdk() {
        val bad = listOf(
            mapOf("operationId" to "op", "body" to ByteArray(0)),                                                       // no summary
            mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap - "recipientKey"),           // a field missing
            mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap + ("amount" to 12.34)),      // not a string
            mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap + ("recipientInstitution" to 1)),
            mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap, "texts" to mapOf("other" to "x")),
            mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap, "texts" to mapOf("confirm" to " ")),
            mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap, "texts" to "Confirm"),
            mapOf("body" to ByteArray(0), "summary" to summaryMap),
        )
        for (args in bad) {
            val port = FakePort()
            assertEquals(args.toString(), "InvalidRequest:PARAMS", run(port, "txConfirmAndSign", args).error)
            assertNull("reached the SDK", port.confirmed)
        }
    }

    @Test
    fun confirmAndSignErrorsAreTheClosedCodesAndNeverASignature() {
        for ((sdk, channel) in listOf("TxSummaryInvalid" to "Transaction:INVALID_SUMMARY", "TxScreenObscured" to "Transaction:SCREEN_OBSCURED",
                "TxCancelled" to "Transaction:CANCELLED", "TxNotEnrolled" to "Transaction:NOT_ENROLLED", "TxSigningFailed" to "Transaction:SIGNING_FAILED")) {
            assertEquals(channel, HybridTransaction.transactionCode(sdk))
            val port = FakePort().apply { confirmOutcome = { _, err -> err(HybridTransaction.transactionCode(sdk)) } }
            val r = run(port, "txConfirmAndSign", mapOf("operationId" to "op", "body" to ByteArray(0), "summary" to summaryMap))
            assertEquals(channel, r.error)
            assertNull(r.value)
            assertEquals(1, r.replies)
        }
    }

    @Test
    fun confirmationCaptionsReplaceOnlyTheOnesSent() {
        val texts = HybridTransaction.confirmationTexts(mapOf("title" to "Confirm the payment", "cancel" to "Cancel"))
        val defaults = br.com.ebees.sentomaru.sdk.ConfirmationTexts()
        assertEquals("Confirm the payment", texts.title)
        assertEquals("Cancel", texts.cancel)
        assertEquals(defaults.confirm, texts.confirm)
        assertEquals(defaults.amount, texts.amount)
        assertEquals(setOf("title", "amount", "recipient", "key", "institution", "confirm", "cancel"),
            HybridTransaction.TEXT_KEYS.take(7).toSet())
    }

    // ---- #833: the profiles without an amount (operation-summary contract)

    @Test
    fun k833ConfirmAndSignPassesBothProfilesAndTheirLabels() {
        val pix = mapOf<String, Any?>("kind" to "pix_key_change", "keyType" to "CPF", "newKey" to "12345678909",
            "holderName" to "Titular Fictício", "holderInstitution" to null)
        var port = FakePort()
        val texts = mapOf("pixKeyTitle" to "Confirm the new PIX key", "keyTypeLabels" to mapOf("EVP" to "Random key"))
        assertEquals("sentomaru-tx-v3.n.t.h.s", run(port, "txConfirmAndSign", mapOf("operationId" to "op-1", "body" to ByteArray(0),
            "summary" to pix, "texts" to texts)).value)
        val shown = port.confirmed!![2] as HybridTransaction.PixKeyChange
        assertEquals(listOf("CPF", "12345678909", "Titular Fictício", null), listOf(shown.keyType, shown.newKey, shown.holderName, shown.holderInstitution))
        assertEquals(texts, port.confirmed!![3])
        assertFalse(shown.toString().contains("12345678909"))

        port = FakePort()
        val approval = mapOf<String, Any?>("kind" to "operation_approval", "action" to "demand_completion", "subject" to "Demanda 4821",
            "reference" to "DEM-4821")
        run(port, "txConfirmAndSign", mapOf("operationId" to "op-1", "body" to ByteArray(0), "summary" to approval,
            "texts" to mapOf("actionLabels" to mapOf("demand_completion" to "Complete request"))))
        val op = port.confirmed!![2] as HybridTransaction.OperationApproval
        assertEquals(listOf("demand_completion", "Demanda 4821", "DEM-4821", null), listOf(op.action, op.subject, op.reference, op.counterpartyName))
    }

    @Test
    fun k833AnUnknownKindIsAnInvalidSummaryAndAMalformedOneIsInvalidParams() {
        val unknown = FakePort()
        assertEquals("Transaction:INVALID_SUMMARY", run(unknown, "txConfirmAndSign", mapOf("operationId" to "op", "body" to ByteArray(0),
            "summary" to mapOf("kind" to "payment", "amount" to "1.00"))).error)
        assertNull(unknown.confirmed)
        val pix = mapOf<String, Any?>("kind" to "pix_key_change", "keyType" to "CPF", "newKey" to "12345678909", "holderName" to "T")
        for (args in listOf(
            mapOf("summary" to pix - "newKey"),
            mapOf("summary" to pix + ("holderInstitution" to 1)),
            mapOf("summary" to mapOf("kind" to 1, "amount" to "1.00")),
            mapOf("summary" to pix, "texts" to mapOf("keyTypeLabels" to "Random key")),
            mapOf("summary" to pix, "texts" to mapOf("actionLabels" to mapOf("a" to " "))),
        )) {
            val port = FakePort()
            assertEquals(args.toString(), "InvalidRequest:PARAMS",
                run(port, "txConfirmAndSign", args + mapOf("operationId" to "op", "body" to ByteArray(0))).error)
            assertNull(port.confirmed)
        }
    }

    @Test
    fun k833CaptionsOfTheProfilesReplaceOnlyTheOnesSent() {
        val texts = HybridTransaction.confirmationTexts(mapOf("action" to "Action", "keyTypeLabels" to mapOf("EVP" to "Random key", "X" to "x"),
            "actionLabels" to mapOf("demand_completion" to "Complete request")))
        val defaults = br.com.ebees.sentomaru.sdk.ConfirmationTexts()
        assertEquals("Action", texts.action)
        assertEquals(defaults.subject, texts.subject)
        assertEquals("Random key", texts.keyTypeLabels[br.com.ebees.sentomaru.sdk.PixKeyType.EVP])
        assertEquals("CPF", texts.keyTypeLabels[br.com.ebees.sentomaru.sdk.PixKeyType.CPF])
        assertEquals(5, texts.keyTypeLabels.size)
        assertEquals(mapOf("demand_completion" to "Complete request"), texts.actionLabels)
    }

    // ---- #840: the shared operation-summary vector (contracts/api/operation-summary-v1-vector.json)

    private val summaryVector: org.json.JSONObject by lazy {
        org.json.JSONObject(java.io.File("../../../contracts/api/operation-summary-v1-vector.json").readText())
    }

    private fun plain(o: org.json.JSONObject): Map<String, Any?> = o.keys().asSequence().associateWith { o.get(it).let { v -> if (v == org.json.JSONObject.NULL) null else v } }

    @Test
    fun theVectorSummariesReachThePortWithEveryField() {
        val cases = summaryVector.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val summary = plain(cases.getJSONObject(i).getJSONObject("summary"))
            val port = FakePort()
            val r = run(port, "txConfirmAndSign", mapOf("operationId" to "op-1", "body" to ByteArray(0), "summary" to summary))
            assertEquals(cases.getJSONObject(i).getString("case"), "sentomaru-tx-v3.n.t.h.s", r.value)
            when (val shown = port.confirmed!![2]) {
                is HybridTransaction.PixKeyChange -> assertEquals(
                    listOf(summary["keyType"], summary["newKey"], summary["holderName"], summary["holderInstitution"]),
                    listOf(shown.keyType, shown.newKey, shown.holderName, shown.holderInstitution))
                is HybridTransaction.OperationApproval -> assertEquals(
                    listOf(summary["action"], summary["subject"], summary["reference"], summary["counterpartyName"]),
                    listOf(shown.action, shown.subject, shown.reference, shown.counterpartyName))
                else -> throw AssertionError("not a profile without an amount: $shown")
            }
        }
    }

    @Test
    fun theVectorRefusalsOfKindNeverReachThePort() {
        // Structural refusals are the bridge's; a field out of its format (mask, case, length) is the SDK's, which reads this same vector.
        val refused = summaryVector.getJSONArray("refusedSummaries")
        val byKind = mapOf("kind ausente (é a forma do v1, não desta)" to "InvalidRequest:PARAMS",
            "kind desconhecido" to "Transaction:INVALID_SUMMARY", "kind payment explícito" to "Transaction:INVALID_SUMMARY")
        var seen = 0
        for (i in 0 until refused.length()) {
            val case = refused.getJSONObject(i)
            val expected = byKind[case.getString("case")] ?: continue
            val port = FakePort()
            assertEquals(case.getString("case"), expected, run(port, "txConfirmAndSign",
                mapOf("operationId" to "op-1", "body" to ByteArray(0), "summary" to plain(case.getJSONObject("summary")))).error)
            assertNull(port.confirmed)
            seen++
        }
        assertEquals(3, seen)
    }

    private class Seven(val l: List<Any?>) {
        operator fun component1() = l[0]; operator fun component2() = l[1]; operator fun component3() = l[2]
        operator fun component4() = l[3]; operator fun component5() = l[4]; operator fun component6() = l[5]
        operator fun component7() = l[6]
    }
}
