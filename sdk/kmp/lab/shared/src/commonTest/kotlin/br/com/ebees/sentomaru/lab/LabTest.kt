package br.com.ebees.sentomaru.lab

import br.com.ebees.sentomaru.kmp.EnrollmentChallenge
import br.com.ebees.sentomaru.kmp.EnrollmentGrant
import br.com.ebees.sentomaru.kmp.InstallationState
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.SentomaruException
import br.com.ebees.sentomaru.kmp.SignalObservation
import br.com.ebees.sentomaru.kmp.SignalsSnapshot
import br.com.ebees.sentomaru.kmp.SignedMessage
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Roda um bloco `suspend` que nunca suspende de verdade (os duplos respondem na hora): sem biblioteca de corrotinas de teste. */
private fun <T> runNow(block: suspend () -> T): T {
    var out: Result<T>? = null
    block.startCoroutine(Continuation(EmptyCoroutineContext) { out = it })
    return checkNotNull(out) { "o fluxo suspendeu" }.getOrThrow()
}

private const val CONFIG = """{"organization":"poc-eval","app":"lab-android","environment":"hml",
"enrollmentUrl":"https://hml.lab.test/android/integrity/v1/poc-eval/lab-android/hml/installations","allowedHost":"hml.lab.test",
"challengeUrl":"https://hml.lab.test/android/integrity/challenges","labBase":"https://hml.lab.test/android/lab","demoUser":"lab"}"""

private const val CHALLENGE_JSON = """{"challengeId":"c-1","challenge":"tok-1","attestationChallenge":"AAECAw==","expiresAt":"2026-11-26T12:00:00Z"}"""

private class FakeClient : SentomaruClient {
    val calls = mutableListOf<String>()
    var current = InstallationState.NotEnrolled
    var wrongSigner: List<String>? = null
    val signerCalls = mutableListOf<List<String>?>()
    var lastChallenge: EnrollmentChallenge? = null
    var lastOptional: Map<String, String> = emptyMap()
    val operationIds = mutableListOf<String>()
    override suspend fun state(): InstallationState { calls += "state"; return current }
    override suspend fun enroll(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant {
        calls += "enroll"; lastChallenge = challenge; current = InstallationState.Enrolled
        return EnrollmentGrant("i", "k", "s", "software", "none")
    }
    override suspend fun rotate(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant { calls += "rotate"; return EnrollmentGrant("i", "k", "s", "software", "none") }
    override suspend fun sign(method: String, targetUri: String, operation: String, body: ByteArray?, optionalHeaders: Map<String, String>): SignedMessage {
        calls += "sign:$operation:$targetUri"; lastOptional = optionalHeaders
        optionalHeaders["x-sentomaru-operation-id"]?.let { operationIds += it }
        if (!targetUri.contains("hml.lab.test")) throw SentomaruException("HostNotAllowed")
        return SignedMessage(mapOf("x-sentomaru-signature" to "sig") + optionalHeaders)
    }
    var failRenew = false
    override suspend fun renewSession(expectedSessionId: String?): String { calls += "renew"; if (failRenew) throw SentomaruException("SessionExpired"); return "x" }
    override suspend fun sessionId(): String? { calls += "sessionId"; return null }
    override suspend fun reset() { calls += "reset"; current = InstallationState.NotEnrolled }
    override suspend fun collectSignals(): List<SignalObservation> { calls += "collectSignals"; return emptyList() }
    override suspend fun collectSignalsSnapshot(rasp: Boolean, expectedSignerDigests: List<String>?): SignalsSnapshot {
        calls += "snapshot:$rasp"; wrongSigner = expectedSignerDigests; signerCalls += expectedSignerDigests
        return SignalsSnapshot("2026-11-26T12:00:00.000Z", 3, emptyList())
    }
}

private class FakeHttp(var status: Int = 200, var body: String = "{}") : LabHttp {
    class Sent(val url: String, val headers: Map<String, String>, val body: String)
    val sent = mutableListOf<Sent>()
    override suspend fun post(url: String, headers: Map<String, String>, body: ByteArray): LabReply {
        sent += Sent(url, headers, body.decodeToString())
        return if (url.endsWith("/challenges")) LabReply(200, CHALLENGE_JSON) else LabReply(status, this.body)
    }
}

private const val ROUTES = ""","reattestChallengeUrl":"https://hml.lab.test/android/integrity/reattest/challenge","reattestSubmitUrl":"https://hml.lab.test/android/integrity/reattest","reattestMinIntervalSeconds":"3600"}"""
private val CONFIG_WITH_ROUTES = CONFIG.removeSuffix("}") + ROUTES.removePrefix("\"\"").removePrefix("\"")

private class FakeReattest(var due: Boolean = true, var result: String = "Completed hardwareStatus=hardware attestationStatus=verified") : LabReattestPlatform {
    var routes: LabReattestRoutes? = null
    var createdWith: SentomaruConfig? = null
    var reattested = 0
    lateinit var client: FakeClient
    override fun createClient(config: SentomaruConfig, routes: LabReattestRoutes): SentomaruClient { createdWith = config; this.routes = routes; client = FakeClient(); return client }
    override fun capabilityOf(client: SentomaruClient): LabReattest? = if (client === this.client) object : LabReattest {
        override suspend fun due() = this@FakeReattest.due
        override suspend fun reattestIfDue(): String { reattested++; return result }
    } else null
}

private class Rig(config: String = CONFIG, val platform: FakeReattest? = null) {
    val client = FakeClient()
    val http = FakeHttp()
    val lines = mutableListOf<String>()
    val smoke = mutableListOf<String>()
    var created: SentomaruConfig? = null
    val log = LabLog(sink = { lines += it }, smokeSink = { smoke += it })
    val runner = LabRunner({ LabConfig.parse(config) }, { created = it; client }, http, log, platform, operationId = { "lab-fixed" })
    fun run(vararg a: LabAction) { for (x in a) runNow { runner.execute(x) } }
}

class LabTest {
    @Test fun prodIsRefusedBeforeTheSdkIsCreated() {
        val r = Rig(CONFIG.replace("\"hml\",", "\"prod\","))
        r.run(LabAction.INITIALIZE)
        assertNull(r.created)
        assertTrue(r.lines.single().contains("ERRO ${LabConfig.REFUSED_ENVIRONMENT}"))
    }

    @Test fun anExampleConfigurationIsRefused() {
        val r = Rig(CONFIG.replace("hml.lab.test", "api.hml.example"))
        r.run(LabAction.INITIALIZE)
        assertNull(r.created)
        assertTrue(r.lines.single().contains("ERRO config-de-exemplo"))
    }

    @Test fun initializeBuildsTheScopeAndTheClosedHostFromTheConfig() {
        val r = Rig()
        r.run(LabAction.INITIALIZE)
        val c = assertNotNull(r.created)
        assertEquals(Triple("poc-eval", "lab-android", "hml"), Triple(c.organization, c.app, c.environment))
        assertEquals(setOf("hml.lab.test"), c.allowedHosts)
        assertTrue(c.renewalUrl!!.endsWith("/hml/sessions"))
    }

    @Test fun theEnrollChallengeIsAnObjectWithTheFourFields() {
        val r = Rig()
        r.run(LabAction.INITIALIZE, LabAction.ENROLL)
        val ch = assertNotNull(r.client.lastChallenge)
        assertEquals("c-1", ch.id); assertEquals("tok-1", ch.token)
        assertContentEquals(byteArrayOf(0, 1, 2, 3), ch.attestationChallenge)
        assertEquals(1_795_694_400_000L, ch.expiresAtEpochMs)
        assertEquals("https://hml.lab.test/android/integrity/challenges", r.http.sent.first().url)
        assertEquals("lab", r.http.sent.first().headers["X-Demo-User"])
    }

    @Test fun anIncompleteOrMalformedChallengeIsRefusedByTheLab() {
        assertFailsWith<LabFailure> { LabChallenge.fromResponse("""{"challengeId":"c"}""") }
        assertFailsWith<LabFailure> { LabChallenge.fromResponse(CHALLENGE_JSON.replace("AAECAw==", "!!")) }
        assertFailsWith<LabFailure> { LabChallenge.fromResponse(CHALLENGE_JSON.replace("2026-11-26T12:00:00Z", "ontem")) }
    }

    @Test fun instantsParseWithOffsetsFractionsAndLeapDays() {
        assertEquals(0L, parseInstantMs("1970-01-01T00:00:00Z"))
        assertEquals(1_709_251_199_250L, parseInstantMs("2024-02-29T23:59:59.250Z"))
        assertEquals(parseInstantMs("2026-11-26T12:00:00Z"), parseInstantMs("2026-11-26T09:00:00-03:00"))
        assertNull(parseInstantMs("2026-13-01T00:00:00Z"))
    }

    @Test fun buttonsMapToTheSdkCalls() {
        val r = Rig()
        r.run(LabAction.INITIALIZE, LabAction.STATE, LabAction.COLLECT_SIGNALS, LabAction.SNAPSHOT_RASP, LabAction.SNAPSHOT_WRONG_SIGNER, LabAction.RENEW, LabAction.RESET)
        assertEquals(listOf("state", "collectSignals", "snapshot:true", "snapshot:true", "renew", "reset"), r.client.calls)
        assertEquals(listOf(LabRunner.WRONG_DIGEST), r.client.wrongSigner)
    }

    @Test fun theConfiguredSignerDigestGoesWithEveryNormalSignalsRequestAndOnlyE05SendsTheWrongOne() {
        val digest = "a".repeat(64)
        val r = Rig(CONFIG.replace("\"demoUser\":\"lab\"", "\"demoUser\":\"lab\",\"expectedSignerDigest\":\"$digest\""))
        r.run(LabAction.INITIALIZE, LabAction.SNAPSHOT_RASP, LabAction.SNAPSHOT_WRONG_SIGNER)
        assertEquals(listOf<List<String>?>(listOf(digest), listOf(LabRunner.WRONG_DIGEST)), r.client.signerCalls)
        val q = Rig(CONFIG.replace("\"demoUser\":\"lab\"", "\"demoUser\":\"lab\",\"expectedSignerDigest\":\"$digest\""))
        q.run(LabAction.INITIALIZE, LabAction.RUN_POLICY)
        // E04, E05 (wrong), E06, E07 are the signals requests: the normal ones carry the configured digest.
        val sent = q.client.signerCalls.filterNotNull()
        assertEquals(listOf(listOf(digest), listOf(LabRunner.WRONG_DIGEST), listOf(digest), listOf(digest)), sent.takeLast(4))
    }

    @Test fun theLaunchModeMapsToTheButtonsAChosenRunWouldPress() {
        assertEquals(listOf(LabAction.RUN_ALL), autorunActions("auto"))
        assertEquals(listOf(LabAction.RUN_ALL, LabAction.RUN_POLICY), autorunActions("policy"))
        assertEquals(emptyList<LabAction>(), autorunActions(null))
        assertEquals(emptyList<LabAction>(), autorunActions("qualquer"))
    }

    @Test fun anInvalidSignerDigestInTheConfigIsIgnoredAndTheOldBehaviourStays() {
        val r = Rig(CONFIG.replace("\"demoUser\":\"lab\"", "\"demoUser\":\"lab\",\"expectedSignerDigest\":\"curto\""))
        r.run(LabAction.INITIALIZE, LabAction.SNAPSHOT_RASP)
        assertEquals(listOf<List<String>?>(null), r.client.signerCalls)
    }

    @Test fun aSignedPostThenTamperAndReplayReuseTheFrozenHeaders() {
        val r = Rig()
        r.run(LabAction.INITIALIZE, LabAction.SIGNED_OK, LabAction.TAMPER, LabAction.REPLAY)
        val (ok, tampered, replayed) = r.http.sent
        assertEquals("https://hml.lab.test/android/lab/basica", ok.url)
        assertTrue(r.client.calls.single { it.startsWith("sign:") }.startsWith("sign:lab_basica:"))
        assertEquals(ok.headers, tampered.headers)
        assertEquals("{\"lab\":\"ADULTERADO\"}", tampered.body)
        assertEquals(ok.body, replayed.body)
        assertTrue(r.lines.any { it.contains("Corpo adulterado HTTP 200") })
    }

    @Test fun signingForAnotherHostIsAnErrorLineWithTheSdkCode() {
        val r = Rig()
        r.run(LabAction.INITIALIZE, LabAction.WRONG_HOST)
        assertTrue(r.lines.last().contains("Assinar para outro host ERRO HostNotAllowed"))
        assertTrue(r.http.sent.isEmpty())
    }

    @Test fun runAllSummaryIsOkOnlyWithoutErrors() {
        val good = Rig()
        good.run(LabAction.RUN_ALL)
        assertTrue(Regex("ROTEIRO COMPLETO OK N/A=\\d+").containsMatchIn(good.lines.last()), good.lines.last())
        val bad = Rig()
        bad.client.failRenew = true
        bad.run(LabAction.RUN_ALL)
        val last = bad.lines.last()
        assertTrue(last.contains("ROTEIRO COMPLETO ERRO passos em ERRO: Renovar sessão"), last)
        assertTrue(Regex("N/A=\\d+").containsMatchIn(last), last)
    }

    @Test fun theBurstCountsAcceptedAndRefused() {
        val r = Rig()
        r.http.status = 429
        r.run(LabAction.INITIALIZE, LabAction.BURST)
        assertEquals(LabRunner.BURST_SIZE, r.http.sent.size)
        assertTrue(r.lines.last().contains("0 aceitas, 20 recusadas"))
    }

    @Test fun reattestationIsUnimplementedInTheCommonApi() {
        val r = Rig()
        r.run(LabAction.REATTEST_DUE)
        assertTrue(r.lines.single().contains("Reatestação devida Unimplemented"))
    }

    @Test fun enrollPrintsTheTwoStatesOfTheServerWithTheirValues() {
        val r = Rig()
        r.run(LabAction.INITIALIZE, LabAction.ENROLL)
        val line = r.lines.last()
        assertTrue(line.contains("hardwareStatus=software attestationStatus=none"), line)
        assertFalse(line.contains("installationId=") || line.contains("keyId=") || line.contains("sessionId="), line)
    }

    @Test fun aStatusThatIsNotAShortWordIsNeverPrinted() {
        assertEquals("?", statusWord("a b"))
        assertEquals("?", statusWord("x".repeat(41)))
        assertEquals("?", statusWord(""))
        assertEquals("device_attested", statusWord("device_attested"))
    }

    @Test fun theConfigReadsBothReattestationRoutesOrNone() {
        val c = LabConfig.parse(CONFIG_WITH_ROUTES)
        assertEquals("https://hml.lab.test/android/integrity/reattest/challenge", c.reattest?.challengeUrl)
        assertEquals("https://hml.lab.test/android/integrity/reattest", c.reattest?.submitUrl)
        assertEquals(3600L, c.reattest?.minIntervalSeconds)
        assertNull(LabConfig.parse(CONFIG).reattest)
        val half = CONFIG.removeSuffix("}") + ",\"reattestSubmitUrl\":\"https://hml.lab.test/x\"}"
        assertEquals("config-reatestacao-incompleta", assertFailsWith<LabFailure> { LabConfig.parse(half) }.code)
    }

    @Test fun withRoutesAndAnAndroidPlatformTheClientIsCreatedWithThem() {
        val platform = FakeReattest()
        val r = Rig(CONFIG_WITH_ROUTES, platform)
        r.run(LabAction.INITIALIZE)
        assertNull(r.created, "a fábrica comum não é usada quando há rotas e plataforma")
        assertEquals("https://hml.lab.test/android/integrity/reattest", platform.routes?.submitUrl)
        assertEquals("poc-eval", platform.createdWith?.organization)
    }

    @Test fun withoutRoutesTheCommonFactoryIsUsedAndTheReattestationSaysNotApplicable() {
        val platform = FakeReattest()
        val r = Rig(CONFIG, platform)
        r.run(LabAction.INITIALIZE, LabAction.REATTEST_DUE)
        assertNotNull(r.created)
        assertNull(platform.routes)
        assertTrue(r.lines.last().contains("Reatestação devida N/A"), r.lines.last())
    }

    @Test fun theReattestationAsksTheClientAndPrintsOnlyTheAnswer() {
        val platform = FakeReattest(due = false)
        val r = Rig(CONFIG_WITH_ROUTES, platform)
        r.run(LabAction.INITIALIZE, LabAction.REATTEST_DUE)
        assertTrue(r.lines.last().contains("Reatestação devida OK devida=false"), r.lines.last())
    }

    @Test fun e15RunsTheReattestationWhenTheRoutesAreThereAndKeepsTheOldAnswerWhenNot() {
        val platform = FakeReattest(result = "Refused CHALLENGE_EXPIRED HTTP 410")
        val r = Rig(CONFIG_WITH_ROUTES, platform)
        r.run(LabAction.RUN_POLICY)
        assertEquals(1, platform.reattested)
        assertTrue(r.lines.any { it.contains("E15 Refused CHALLENGE_EXPIRED HTTP 410") }, r.lines.filter { it.startsWith("E15") }.toString())
        val plain = Rig()
        plain.run(LabAction.RUN_POLICY)
        assertTrue(plain.lines.any { it.contains("E15 Unimplemented") })
        val noRoutes = Rig(CONFIG, FakeReattest())
        noRoutes.run(LabAction.RUN_POLICY)
        assertTrue(noRoutes.lines.any { it.contains("E15 N/A") })
    }

    @Test fun smokeEmitsTheD22ProtocolLines() {
        val r = Rig()
        r.run(LabAction.SMOKE)
        assertEquals(
            listOf("initialize", "state", "collectSignals", "collectSignalsSnapshot", "sessionId").map { "SMOKE kmp $it OK" } + "SMOKE kmp DONE",
            r.smoke,
        )
    }

    @Test fun policyEventsRunInOrderAndUnsignedOnesNeverSign() {
        val r = Rig()
        r.run(LabAction.RUN_POLICY)
        val ids = r.lines.mapNotNull { Regex("^SentomaruLab (E\\d+[ab]?) ").find(it)?.groupValues?.get(1) }
        assertEquals(listOf("E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08a", "E08b", "E09", "E10", "E11", "E12", "E13", "E14", "E15"), ids)
        assertEquals(listOf("lab-fixed", "lab-fixed"), r.client.operationIds)
        assertTrue(r.lines.any { it.contains("E12") && it.contains("ERRO HostNotAllowed") })
        assertTrue(r.lines.any { it.contains("E15 Unimplemented") })
    }

    @Test fun theLogNeverCarriesASessionIdAKeyOrAToken() {
        val secrets = listOf(
            "3f2b8c1e-9d4a-4e6b-8a1c-0123456789ab",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "Bearer abc.def.ghi",
        )
        val lines = mutableListOf<String>()
        val log = LabLog(sink = { lines += it })
        for (s in secrets) log.line("Botão", "ERRO", "detalhe $s fim")
        assertFalse(lines.any { l -> secrets.any { it.removePrefix("Bearer ") in l } })
        assertTrue(lines.all { it.startsWith("SentomaruLab ") && it.contains("[oculto]") })
    }

    @Test fun toStringOfTheSensitiveObjectsOmitsValues() {
        val ch = LabChallenge.fromResponse(CHALLENGE_JSON)
        assertEquals("LabChallenge(valores omitidos)", ch.toString())
        assertEquals("LabSigned(valores omitidos)", LabSigned("u", ByteArray(0), mapOf("k" to "v")).toString())
        assertEquals("LabConfig(valores omitidos)", LabConfig.parse(CONFIG).toString())
    }
}
