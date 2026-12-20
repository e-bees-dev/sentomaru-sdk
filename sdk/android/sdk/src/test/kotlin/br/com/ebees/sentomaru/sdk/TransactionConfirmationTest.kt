package br.com.ebees.sentomaru.sdk

import br.com.ebees.sentomaru.core.*
import br.com.ebees.sentomaru.signer.EcdsaSignatureFormat
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

/**
 * Plan 44 F4 (G27), Android client side: the canonical summary and the v3 bytes against the fixed cross-language vector
 * contracts/api/transaction-keys-v3-vector.json (the one the server's C# tests and the Swift tests read), and
 * `confirmAndSign` with JDK keys, a scripted confirmation screen and a scripted prompt (no Keystore, no Activity and no
 * BiometricPrompt on the JVM). The decisions of the real screen (covered touch, arming, rows) are tested through
 * `ConfirmationRules`; the screen itself and the prompt are measured on a device (the plan 44 F4 device roteiro, perf-app TransactionConfirmationInstrumentedTest).
 */
class TransactionConfirmationTest {
    // ---- the shared v3 vector (read from the contract file, never copied; a change of the file or the code breaks this test)

    private val vector: Map<String, Any?> = @Suppress("UNCHECKED_CAST") (MiniJson.parse(listOf(
        "contracts/api/transaction-keys-v3-vector.json", "../../../contracts/api/transaction-keys-v3-vector.json",
        "../../contracts/api/transaction-keys-v3-vector.json").map { java.io.File(it) }.first { it.isFile }.readText()) as Map<String, Any?>)

    private fun text(name: String) = vector.getValue(name) as String

    @Suppress("UNCHECKED_CAST")
    private fun summaryOf(value: Any?): TransactionSummary = (value as Map<String, Any?>).let {
        TransactionSummary(it["amount"] as String, it["currency"] as String, it["recipientName"] as String,
            it["recipientKey"] as String, it["recipientInstitution"] as String?)
    }

    @Suppress("UNCHECKED_CAST")
    private fun cases(name: String) = vector.getValue(name) as List<Map<String, Any?>>

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    /** S10 / F4-09 on the Kotlin side: same canonical bytes, hash, signed bytes and header as the server and the Swift SDK. */
    @Test fun theCanonicalSummaryAndTheV3BytesAreTheCrossLanguageVector() {
        val summary = summaryOf(vector["summary"])
        assertEquals(text("summaryCanonicalUtf8"), String(summary.canonical()!!, Charsets.UTF_8))
        val hash = summary.hash()!!
        assertEquals(text("summaryHashHex"), hex(hash))
        val issuedAt = (vector.getValue("issuedAt") as Long)
        val nonce = Base64.getUrlDecoder().decode(text("nonceBase64Url"))
        val body = text("bodyUtf8").toByteArray(Charsets.UTF_8)
        val message = TransactionSignature.message(nonce, issuedAt, text("operationId"), body, hash)
        assertEquals(text("signedBytes"), String(message, Charsets.UTF_8))
        // The vector's signature (made by a key outside the SDK) verifies over the v3 bytes the SDK builds, not over the v2 ones.
        val key = java.security.KeyFactory.getInstance("EC").generatePublic(
            java.security.spec.X509EncodedKeySpec(Base64.getDecoder().decode(text("publicKeySpkiBase64"))))
        val p1363 = Base64.getUrlDecoder().decode(text("signatureP1363Base64Url"))
        fun verifies(bytes: ByteArray) = Signature.getInstance("SHA256withECDSA")
            .run { initVerify(key); update(bytes); verify(EcdsaSignatureFormat.p1363ToDer(p1363)) }
        assertTrue(verifies(message))
        assertFalse(verifies(TransactionSignature.message(nonce, issuedAt, text("operationId"), body)))
        assertFalse(verifies(TransactionSignature.message(nonce, issuedAt, text("operationId"), body, ByteArray(32))))
        // The vector keeps the hash in hex and the header as a template: assembled here from its parts.
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val header = listOf("sentomaru-tx-v3", text("nonceBase64Url"), issuedAt.toString(), b64.encodeToString(hash),
            text("signatureP1363Base64Url")).joinToString(".")
        assertEquals(header, TransactionSignature.header(nonce, issuedAt, hash, p1363))
        assertTrue(V3.matches(header))
    }

    @Test fun aDecomposedNameHasTheSameCanonicalForm() {
        val expected = summaryOf(vector["summary"]).canonical()!!
        for (same in cases("sameCanonical")) {
            val other = summaryOf(same["summary"])
            assertNotEquals("the vector really carries another spelling", summaryOf(vector["summary"]).recipientName, other.recipientName)
            assertArrayEquals(same["case"] as String, expected, other.canonical())
        }
    }

    /** K04: every refused summary of the vector has no canonical form, so it is never shown nor signed. */
    @Test fun everyRefusedSummaryOfTheVectorIsRefused() {
        val refused = cases("refusedSummaries")
        assertTrue(refused.size >= 9)
        for (case in refused) assertNull(case["case"] as String, summaryOf(case["summary"]).canonical())
        fun s(amount: String = "1.00", currency: String = "BRL", name: String = "A", key: String = "k", institution: String? = null) =
            TransactionSummary(amount, currency, name, key, institution)
        assertNull(s(name = "a​b").canonical())             // format (zero width space)
        assertNull(s(name = "a\nb").canonical())                 // control
        assertNull(s(name = "a b").canonical())             // line separator
        assertNull(s(name = "a\uD800b").canonical())             // unpaired surrogate
        assertNull(s(name = " Ana").canonical())            // space separator at the start
        assertNull(s(institution = "").canonical())              // an institution, when present, is not empty
        assertNull(s(institution = "Banco ").canonical())
        assertNotNull(s(name = "Ana 😀").canonical())  // a pair (emoji) is one code point and is accepted
        assertNotNull(s(name = "a".repeat(139) + "😀").canonical()) // 140 code points, 141 UTF-16 units
        assertNotNull(s(amount = "999999999999.99").canonical())
        assertNull(s(amount = "1000000000000.00").canonical())
        assertNotNull(s(amount = "0.00").canonical())
        assertNull(s(amount = "-1.00").canonical())
        assertNull(s(amount = "1.00\n").canonical())
        assertNull(s(amount = "１.00").canonical())               // a full width digit is not [0-9]
        assertNull(s(key = "k".repeat(78)).canonical())
        assertNotNull(s(key = "!".repeat(77)).canonical())
        assertNull(s(key = "ç").canonical())
        assertEquals("{\"amount\":\"1.00\",\"currency\":\"BRL\",\"recipientName\":\"a\\\\b\\\"c\",\"recipientKey\":\"k\"}",
            String(s(name = "a\\b\"c").canonical()!!, Charsets.UTF_8))
    }

    /** F4-15: a summary that reaches a log carries none of the recipient's data. */
    @Test fun aSummaryNeverPrintsItsValues() {
        val text = TransactionSummary("10.00", "BRL", "Ana Fictícia", "ana@exemplo.invalid", "Banco").toString()
        for (value in listOf("10.00", "Ana", "ana@exemplo.invalid", "Banco")) assertFalse(text, text.contains(value))
    }

    // ---- confirmAndSign with JDK keys, a scripted screen and a scripted prompt

    private val now = Instant.parse("2026-12-14T12:00:00Z")
    private val config = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")
    private val opId = "0123456789abcdef-op"
    private val body = "{\"pix\":{\"valor\":\"10.00\"}}".toByteArray()
    private val summary = TransactionSummary("10.00", "BRL", "Ana", "ana@exemplo.invalid")
    private val issuedAt = 1_793_000_000L

    private class MemoryState : InstallationStore {
        var value: InstallationRecord? = null
        override fun read() = value
        override fun write(record: InstallationRecord?) { value = record }
    }

    private class JcaKeys : InstallationKeys {
        val keys = mutableMapOf<String, KeyPair>()
        override fun exists(alias: String) = keys.containsKey(alias)
        override fun generate(alias: String, challenge: ByteArray, strongBox: Boolean): KeyMaterial { keys[alias] = pair(); return material(alias) }
        override fun material(alias: String) = KeyMaterial(keys.getValue(alias).public.encoded, emptyList())
        override fun sign(alias: String, bytes: ByteArray) = Signature.getInstance("SHA256withECDSAinP1363Format")
            .run { initSign(keys.getValue(alias).private); update(bytes); sign() }
        override fun delete(alias: String) { keys.remove(alias) }
        override fun deleteOwned(prefix: String) { keys.keys.filter { it.startsWith(prefix) }.forEach { keys.remove(it) } }
    }

    private class TxKeys : TransactionKeys {
        val keys = mutableMapOf<String, KeyPair>()
        var initSigns = 0
        override fun exists(alias: String) = keys.containsKey(alias)
        override fun generate(alias: String, challenge: ByteArray, strongBox: Boolean, strongBiometricOnly: Boolean): KeyMaterial {
            keys[alias] = pair(); return KeyMaterial(keys.getValue(alias).public.encoded, listOf(byteArrayOf(1)))
        }
        override fun initSign(alias: String): Signature {
            initSigns++
            return Signature.getInstance("SHA256withECDSA").apply { initSign(keys.getValue(alias).private) }
        }
        override fun delete(alias: String) { keys.remove(alias) }
    }

    /** Counts the bytes drawn: a nonce is 16 of them, so "no nonce" means 0. */
    private class CountingRandom : SecureRandom() {
        var drawn = 0
        override fun nextBytes(bytes: ByteArray) { drawn += bytes.size; super.nextBytes(bytes) }
    }

    private class Prompt(val outcome: TransactionError? = null) : TransactionAuthenticator {
        var shown = 0
        override fun authenticate(signature: Signature, onAuthenticated: (Signature) -> Unit, onError: (TransactionError) -> Unit) {
            shown++
            if (outcome == null) onAuthenticated(signature) else onError(outcome)
        }
    }

    private class Screen(vararg val outcomes: ConfirmationOutcome) : TransactionConfirming {
        val shown = mutableListOf<TransactionSummary>()
        override fun confirm(summary: TransactionSummary, onOutcome: (ConfirmationOutcome) -> Unit) {
            shown += summary
            outcomes.forEach(onOutcome)
        }
    }

    private val txKeys = TxKeys()
    private val random = CountingRandom()

    private fun enrolledSigner(withTxKey: Boolean = true): SentomaruTransactionSigner {
        val client = SentomaruClient(config, JcaKeys(), MemoryState(), Clock.fixed(now, ZoneOffset.UTC))
        client.enroll(EnrollmentChallenge(UUID.randomUUID().toString(), Base64.getEncoder().encodeToString(ByteArray(32) { 1 }),
            ByteArray(32) { 8 }, now.plusSeconds(120))) { m ->
            EnrollmentGrant(UUID.randomUUID().toString(), m.header("x-sentomaru-session")!!, UUID.randomUUID().toString(), "hardware", "verified")
        }
        val signer = SentomaruTransactionSigner(client, txKeys, random, TransactionSignatureVersion.V2, { issuedAt }, { false })
        if (withTxKey) {
            val id = UUID.randomUUID().toString()
            signer.prepareEnrollment(TransactionKeyChallenge(id, id, ByteArray(32) { 8 }, now.plusSeconds(120)))
            signer.commitEnrollment()
        }
        random.drawn = 0
        return signer
    }

    private fun run(signer: SentomaruTransactionSigner, screen: TransactionConfirming, prompt: TransactionAuthenticator = Prompt(),
                    s: TransactionSummary = summary, operationId: String = opId): Pair<String?, TransactionError?> {
        var value: String? = null
        var error: TransactionError? = null
        var calls = 0
        signer.confirmAndSign(operationId, body, s, screen, prompt, { value = it; calls++ }, { error = it; calls++ })
        assertEquals("exactly one callback", 1, calls)
        return value to error
    }

    /** K03: a clean confirmation and an approved prompt give a v3 header over the body and the hash of the summary shown. */
    @Test fun confirmAndSignShowsTheSummaryThenSignsV3OverItsHash() {
        val signer = enrolledSigner()
        val screen = Screen(ConfirmationOutcome.CONFIRMED)
        val prompt = Prompt()
        val (header, error) = run(signer, screen, prompt)
        assertNull(error)
        assertEquals(listOf(summary), screen.shown)
        assertEquals(1, prompt.shown)
        assertTrue(header!!, V3.matches(header))
        val parts = header.split('.')
        val dec = Base64.getUrlDecoder()
        val hash = summary.hash()!!
        assertArrayEquals(hash, dec.decode(parts[3]))
        assertEquals(issuedAt.toString(), parts[2])
        val nonce = dec.decode(parts[1])
        val public = txKeys.keys.values.single().public
        fun verifies(h: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(public); update(TransactionSignature.message(nonce, issuedAt, opId, body, h))
            verify(EcdsaSignatureFormat.p1363ToDer(dec.decode(parts[4])))
        }
        assertTrue(verifies(hash))
        // Another summary is another message: what the server calls tx-summary-mismatch.
        assertFalse(verifies(TransactionSummary("10.00", "BRL", "Outra", "ana@exemplo.invalid").hash()!!))
        assertEquals(TransactionSignature.NONCE_BYTES, random.drawn)
    }

    /** The screen gets the NFC form, the one that is hashed. */
    @Test fun theScreenGetsTheNormalizedSummary() {
        val screen = Screen(ConfirmationOutcome.CONFIRMED)
        val (header, _) = run(enrolledSigner(), screen, s = TransactionSummary("10.00", "BRL", "João", "k"))
        assertEquals("João", screen.shown.single().recipientName)
        assertArrayEquals(TransactionSummary("10.00", "BRL", "João", "k").hash(), Base64.getUrlDecoder().decode(header!!.split('.')[3]))
    }

    /** K02/K05: cancel and a covered touch are recoverable, open no prompt, draw no nonce and sign nothing; the key stays. */
    @Test fun cancelAndACoveredTouchSignNothing() {
        for ((outcome, expected) in listOf(ConfirmationOutcome.CANCELLED to "TxCancelled", ConfirmationOutcome.SCREEN_OBSCURED to "TxScreenObscured")) {
            val signer = enrolledSigner()
            val prompt = Prompt()
            val (value, error) = run(signer, Screen(outcome), prompt)
            assertNull(value)
            assertEquals(expected, error!!.code)
            assertTrue(error.recoverable)
            assertEquals(0, prompt.shown)
            assertEquals(0, random.drawn)
            assertEquals(0, txKeys.initSigns)
            assertTrue(signer.isEnrolled())
        }
    }

    /** K05 after the screen: a cancelled prompt is TxCancelled, as for v2; the key stays. */
    @Test fun aCancelledPromptAfterTheScreenIsRecoverable() {
        val signer = enrolledSigner()
        val (value, error) = run(signer, Screen(ConfirmationOutcome.CONFIRMED), Prompt(TransactionError.Cancelled()))
        assertNull(value)
        assertTrue(error is TransactionError.Cancelled && error.recoverable)
        assertTrue(signer.isEnrolled())
    }

    /** K04 and the other checks before the screen: nothing is shown, no nonce, no prompt. */
    @Test fun anInvalidSummaryAMissingKeyOrABadOperationShowNothing() {
        val cases = listOf(
            Triple(enrolledSigner(), TransactionSummary("10", "BRL", "Ana", "k"), opId) to "TxSummaryInvalid",
            Triple(enrolledSigner(withTxKey = false), summary, opId) to "TxNotEnrolled",
            Triple(enrolledSigner(), summary, "short") to "TxSigningFailed",
        )
        for ((input, code) in cases) {
            val screen = Screen(ConfirmationOutcome.CONFIRMED)
            val prompt = Prompt()
            val (value, error) = run(input.first, screen, prompt, input.second, input.third)
            assertNull(value)
            assertEquals(code, error!!.code)
            assertTrue(screen.shown.isEmpty())
            assertEquals(0, prompt.shown)
            assertEquals(0, random.drawn)
        }
        assertFalse(TransactionError.SummaryInvalid().recoverable)
    }

    /** A faulty screen that answers twice gets one answer through: one prompt, one callback. */
    @Test fun aSecondAnswerOfTheScreenIsIgnored() {
        val prompt = Prompt()
        val (value, error) = run(enrolledSigner(), Screen(ConfirmationOutcome.CONFIRMED, ConfirmationOutcome.CONFIRMED), prompt)
        assertNotNull(value); assertNull(error)
        assertEquals(1, prompt.shown)
        val (v2, e2) = run(enrolledSigner(), Screen(ConfirmationOutcome.CANCELLED, ConfirmationOutcome.CONFIRMED), Prompt())
        assertNull(v2); assertTrue(e2 is TransactionError.Cancelled)
    }

    /** `sign` (v2) is unchanged by v3: same label, no summary line. */
    @Test fun signStillMakesV2() {
        val signer = enrolledSigner()
        var header: String? = null
        signer.sign(opId, body, Prompt(), { header = it }, { fail(it.code) })
        assertTrue(header!!.startsWith("sentomaru-tx-v2."))
        assertEquals(4, header!!.split('.').size)
    }

    // ---- the decisions of the real screen (ConfirmationRules) and the registry

    /** K02 / F4-01 / Q-F4-3: a covered touch on the confirm button is refused; elsewhere it passes; before arming it is swallowed. */
    @Test fun aCoveredTouchOnTheConfirmButtonIsRefused() {
        val obscured = ConfirmationRules.FLAG_WINDOW_IS_OBSCURED
        val partly = ConfirmationRules.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        assertEquals(0x1, obscured); assertEquals(0x2, partly) // MotionEvent's stable values
        for (armed in listOf(true, false)) {
            assertEquals(ConfirmationRules.Touch.REFUSE_OBSCURED, ConfirmationRules.touch(true, armed, obscured))
            assertEquals(ConfirmationRules.Touch.REFUSE_OBSCURED, ConfirmationRules.touch(true, armed, partly))
            assertEquals(ConfirmationRules.Touch.REFUSE_OBSCURED, ConfirmationRules.touch(true, armed, partly or 0x40))
            assertEquals(ConfirmationRules.Touch.PASS, ConfirmationRules.touch(false, armed, obscured or partly))
        }
        assertEquals(ConfirmationRules.Touch.IGNORE, ConfirmationRules.touch(true, false, 0))
        assertEquals(ConfirmationRules.Touch.PASS, ConfirmationRules.touch(true, true, 0))
        assertTrue(ConfirmationRules.ARM_DELAY_MS in 300..1000)
        assertFalse(ConfirmationRules.protectedEnough(secure = false))
        assertTrue(ConfirmationRules.protectedEnough(secure = true))
    }

    /** K06: what is drawn is a function of the summary fields only; the app's texts are captions, and the amount is not reformatted. */
    @Test fun theRowsComeOnlyFromTheFields() {
        val full = TransactionSummary("1250.00", "BRL", "Ana", "+5511900000000", "Banco Fictício")
        assertEquals(listOf("Valor" to "BRL 1250.00", "Favorecido" to "Ana", "Chave" to "+5511900000000", "Instituição" to "Banco Fictício"),
            ConfirmationRules.rows(full, ConfirmationTexts()))
        assertEquals(3, ConfirmationRules.rows(summary, ConfirmationTexts()).size)
        val english = ConfirmationTexts(amount = "Amount", recipient = "Payee", key = "Key", institution = "Bank")
        assertEquals(listOf("BRL 1250.00", "Ana", "+5511900000000", "Banco Fictício"), ConfirmationRules.rows(full, english).map { it.second })
    }

    /** F4-15: the Intent carries a random token, never the summary; a token is good once. */
    @Test fun theRegistryHandsOutRandomOneTimeTokens() {
        val before = ConfirmationRegistry.size()
        val entry = ConfirmationRegistry.Pending(summary, ConfirmationTexts()) {}
        val a = ConfirmationRegistry.put(entry)
        val b = ConfirmationRegistry.put(entry)
        assertNotEquals(a, b)
        assertTrue(a.matches(Regex("[A-Za-z0-9_-]{22}")))
        assertFalse(a.contains("Ana"))
        assertSame(entry, ConfirmationRegistry.take(a))
        assertNull(ConfirmationRegistry.take(a))
        assertNull(ConfirmationRegistry.take(null))
        ConfirmationRegistry.take(b)
        assertEquals(before, ConfirmationRegistry.size())
    }

    private companion object {
        val V3 = Regex("""\Asentomaru-tx-v3\.[A-Za-z0-9_-]{22}\.[0-9]{10}\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{86}\z""")
        fun pair(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    }

    /** Minimal strict JSON reader for the vector (no JSON library on the JVM test classpath of this module). */
    private object MiniJson {
        fun parse(text: String): Any? = Reader(text).run { value().also { skipWs(); require(pos == text.length) { "trailing data" } } }

        private class Reader(val s: String) {
            var pos = 0
            fun skipWs() { while (pos < s.length && s[pos] in " \t\r\n") pos++ }
            fun value(): Any? {
                skipWs()
                return when (val c = s[pos]) {
                    '{' -> obj()
                    '[' -> arr()
                    '"' -> str()
                    't' -> literal("true", true)
                    'f' -> literal("false", false)
                    'n' -> literal("null", null)
                    else -> if (c == '-' || c.isDigit()) num() else error("unexpected '$c' at $pos")
                }
            }
            fun literal(word: String, v: Any?): Any? { require(s.startsWith(word, pos)) { "bad literal at $pos" }; pos += word.length; return v }
            fun num(): Long {
                val start = pos
                if (s[pos] == '-') pos++
                while (pos < s.length && s[pos].isDigit()) pos++
                require(pos < s.length && s[pos] !in ".eE") { "only integers expected at $start" }
                return s.substring(start, pos).toLong()
            }
            fun str(): String {
                require(s[pos++] == '"')
                val sb = StringBuilder()
                while (true) {
                    when (val c = s[pos++]) {
                        '"' -> return sb.toString()
                        '\\' -> when (val e = s[pos++]) {
                            '"', '\\', '/' -> sb.append(e)
                            'n' -> sb.append('\n')
                            't' -> sb.append('\t')
                            'r' -> sb.append('\r')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000c')
                            'u' -> sb.append(s.substring(pos, pos + 4).toInt(16).toChar()).also { pos += 4 }
                            else -> error("bad escape at $pos")
                        }
                        else -> sb.append(c)
                    }
                }
            }
            fun arr(): List<Any?> {
                pos++
                val out = mutableListOf<Any?>()
                skipWs()
                if (s[pos] == ']') return out.also { pos++ }
                while (true) {
                    out += value()
                    skipWs()
                    when (s[pos++]) { ',' -> continue; ']' -> return out; else -> error("bad array at $pos") }
                }
            }
            fun obj(): Map<String, Any?> {
                pos++
                val out = linkedMapOf<String, Any?>()
                skipWs()
                if (s[pos] == '}') return out.also { pos++ }
                while (true) {
                    skipWs()
                    val key = str()
                    skipWs()
                    require(s[pos++] == ':') { "expected ':' at $pos" }
                    require(!out.containsKey(key)) { "duplicate key $key" }
                    out[key] = value()
                    skipWs()
                    when (s[pos++]) { ',' -> continue; '}' -> return out; else -> error("bad object at $pos") }
                }
            }
        }
    }
}
