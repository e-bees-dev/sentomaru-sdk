package br.com.ebees.sentomaru.eventlab

import br.com.ebees.sentomaru.core.SentomaruError
import br.com.ebees.sentomaru.core.SentomaruException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Duplo da [LabPort]: registra cada chamada pelo nome, sem SDK nem rede. */
private class FakePort : LabPort {
    val calls = ArrayList<String>()
    var state = "NotEnrolled"
    var failOn: String? = null
    private fun rec(name: String) { calls.add(name); if (failOn == name) throw SentomaruException(SentomaruError.HostNotAllowed()) }
    override fun initialize(config: LabConfig) = rec("initialize")
    override fun state(): String { rec("state"); return state }
    override fun reenrollmentReason(): String? { rec("reenrollmentReason"); return null }
    override fun fetchChallenge(): LabChallenge { rec("fetchChallenge"); return LabChallenge("id", "tok", "AAAA", 1L) }
    override fun enroll(challenge: LabChallenge): List<String> { rec("enroll"); state = "Enrolled"; return listOf("installationId") }
    override fun rotate(challenge: LabChallenge): List<String> { rec("rotate"); return listOf("keyId") }
    override fun renewSession() = rec("renewSession")
    override fun reattestationDue(): Boolean { rec("reattestationDue"); return true }
    override fun reattest(): String { rec("reattest"); return "Completed" }
    override fun reset() { rec("reset"); state = "NotEnrolled" }
    override fun collectSignals(): Int { rec("collectSignals"); return 6 }
    override fun snapshot(rasp: Boolean, expectedSigners: List<String>?): List<String> { rec("snapshot rasp=$rasp signers=${expectedSigners?.size}"); return listOf("catalogVersion") }
    var d19Lines = listOf("20x native_instrumentation NOT_DETECTED {}", "ms min=1 median=2 max=3 runs=20")
    override fun d19Probe(runs: Int): List<String> { rec("d19Probe runs=$runs"); return d19Lines }
    override fun deviceInfo(): List<String> { rec("deviceInfo"); return listOf("fabricante=google modelo=Pixel api=34", "Atestação StrongBox chain=3 attestationSecurityLevel=StrongBox") }
    override fun hasSessionId(): Boolean { rec("sessionId"); return true }
    override fun post(request: LabRequest): LabPost {
        rec("post ${request.url.substringAfterLast('/')} signals=${request.includeSignals}")
        if (request.url == LabRunner.OTHER_HOST_URL) throw SentomaruException(SentomaruError.HostNotAllowed()) // o SDK real recusa antes de assinar
        return LabPost(200, null)
    }
    override fun signFrozen(request: LabRequest): LabSigned { rec("signFrozen"); return LabSigned(request.url, request.body.toByteArray(), listOf("Signature" to "x")) }
    override fun sendFrozen(signed: LabSigned, bodyOverride: ByteArray?): LabPost { rec("sendFrozen override=${bodyOverride != null}"); return LabPost(200, null) }
    override fun postUnsigned(url: String, body: String): LabPost { rec("postUnsigned ${url.substringAfterLast('/')}"); return LabPost(401, "proof-required") }
}

private fun config(env: String = "hml") = LabConfig.parse(
    """{"organization":"poc-eval","app":"lab-android","environment":"$env",
        "enrollmentUrl":"https://exemplos-hml.sentomaru.com.br/android/integrity/v1/poc-eval/lab-android/hml/installations",
        "allowedHost":"exemplos-hml.sentomaru.com.br","challengeUrl":"https://exemplos-hml.sentomaru.com.br/android/integrity/challenges",
        "labBase":"https://exemplos-hml.sentomaru.com.br/android/lab"}""")

class LabRunnerTest {
    private val logged = ArrayList<String>()
    private val smoke = ArrayList<String>()
    private val log = LabLog(logcat = { logged.add(it) }, persist = {}, smokeSink = { smoke.add(it) })

    @Test fun cadaBotaoChamaOQueAEspecificacaoManda() {
        val expected = mapOf(
            LabAction.INITIALIZE to listOf("initialize"),
            LabAction.STATE to listOf("state", "reenrollmentReason"),
            LabAction.ENROLL to listOf("fetchChallenge", "enroll"),
            LabAction.ROTATE to listOf("fetchChallenge", "rotate"),
            LabAction.RENEW to listOf("renewSession"),
            LabAction.REATTEST_DUE to listOf("reattestationDue"),
            LabAction.RESET to listOf("reset"),
            LabAction.COLLECT_SIGNALS to listOf("collectSignals"),
            LabAction.SNAPSHOT_RASP to listOf("snapshot rasp=true signers=null"),
            LabAction.SNAPSHOT_WRONG_SIGNER to listOf("snapshot rasp=true signers=1"),
            LabAction.SIGNED_OK to listOf("signFrozen", "sendFrozen override=false"),
            LabAction.BURST to List(20) { "post basica signals=false" },
            LabAction.WRONG_HOST to listOf("post lab signals=false"),
            LabAction.TETO_ENSAIO to listOf("initialize", "state", "fetchChallenge", "enroll", "post teto-ensaio signals=false"),
        )
        for ((action, calls) in expected) {
            val port = FakePort(); val r = LabRunner(port, log) { config() }
            r.execute(action)
            assertEquals(action.name, calls, port.calls)
        }
        // Todo botão do catálogo ou está aqui ou é um dos roteiros/adulteração/replay/fumaça testados abaixo.
        val dev = FakePort(); LabRunner(dev, log) { throw LabFailure("sem-config") }.execute(LabAction.DEVICE_INFO)
        assertEquals(listOf("deviceInfo"), dev.calls)
        assertEquals(listOf("Aparelho OK fabricante=google modelo=Pixel api=34", "Aparelho OK Atestação StrongBox chain=3 attestationSecurityLevel=StrongBox"), logged.takeLast(2))
        for (a in LabAction.entries.filter { it.group == LabGroup.D19 }) {
            val port = FakePort(); LabRunner(port, log) { config() }.execute(a)
            assertEquals(a.name, listOf("d19Probe runs=20"), port.calls)
        }
        val composite = setOf(LabAction.RUN_ALL, LabAction.RUN_POLICY, LabAction.SMOKE, LabAction.TAMPER, LabAction.REPLAY, LabAction.RESUME_CHECK, LabAction.OFFLINE_RETRY)
        assertEquals(LabAction.entries.toSet(), expected.keys + composite + LabAction.entries.filter { it.group == LabGroup.D19 } + LabAction.DEVICE_INFO)
    }

    @Test fun d19RegistraUmaLinhaPorResultadoSemRedeNemConfiguracao() {
        val port = FakePort()
        val r = LabRunner(port, log) { throw LabFailure("sem-config") }
        r.execute(LabAction.D19_FRIDA_GADGET)
        assertEquals(listOf("d19Probe runs=20"), port.calls)
        assertEquals(listOf("D-19 adv-frida-gadget OK 20x native_instrumentation NOT_DETECTED {}", "D-19 adv-frida-gadget OK ms min=1 median=2 max=3 runs=20"), logged)
    }

    @Test fun d19FalhaDaSondaViraErroComCodigo() {
        val port = FakePort().apply { failOn = "d19Probe runs=20" }
        LabRunner(port, log) { config() }.execute(LabAction.D19_CLEAN)
        assertEquals(listOf("D-19 adv-clean ERRO HostNotAllowed"), logged.map { it.replace(Regex("\\s+$"), "") }.filter { it.startsWith("D-19") })
    }

    @Test fun lancamentoPorLinhaD19() {
        assertEquals(LabAction.D19_FRIDA_GADGET, LabAction.fromD19Line("adv-frida-gadget"))
        assertEquals(LabAction.D19_CLEAN, LabAction.fromD19Line("adv-clean"))
        for (bad in listOf(null, "", "ios-clean", "ADV-CLEAN", "adv-clean ")) assertEquals("$bad", null, LabAction.fromD19Line(bad))
        LabAction.entries.filter { it.group == LabGroup.D19 }.forEach { assertEquals(it, LabAction.fromD19Line(it.d19Line)) }
    }

    @Test fun desafioAceitaOffsetEFracaoDeSeteDigitosDoServidor() {
        fun json(exp: String) = """{"challengeId":"i","challenge":"t","attestationChallenge":"AAAA","expiresAt":"$exp"}"""
        // 2026-11-27T12:00:00Z
        val base = java.time.Instant.parse("2026-11-27T12:00:00Z").toEpochMilli()
        assertEquals(base, LabChallenge.fromResponse(json("2026-11-27T12:00:00Z")).expiresAtEpochMs)
        assertEquals(base, LabChallenge.fromResponse(json("2026-11-27T12:00:00+00:00")).expiresAtEpochMs)
        assertEquals(base + 123, LabChallenge.fromResponse(json("2026-11-27T12:00:00.1234567+00:00")).expiresAtEpochMs)
        assertEquals(base, LabChallenge.fromResponse(json("2026-11-27T09:00:00-03:00")).expiresAtEpochMs)
        try { LabChallenge.fromResponse(json("amanha")); fail() } catch (e: LabFailure) { assertEquals("desafio-expiracao-invalida", e.code) }
    }

    @Test fun linhasD19SaoOsIdentificadoresDaMatriz() {
        val ids = LabAction.entries.filter { it.group == LabGroup.D19 }.map { it.d19Line }
        assertEquals(listOf("adv-clean", "adv-frida-server", "adv-frida-gadget", "adv-frida-renamed", "adv-objection", "adv-lsposed", "adv-ptrace"), ids)
        assertTrue(ids.all { Regex("[a-z0-9-]{1,32}").matches(it!!) })
    }

    @Test fun ensaioDoTetoAvaliaUmaVezComAOperacaoCerta() {
        val sent = ArrayList<LabRequest>()
        val port = object : LabPort by FakePort() {
            override fun post(request: LabRequest): LabPost { sent.add(request); return LabPost(401, "step-up-required") }
        }
        val r = LabRunner(port, log) { config() }
        r.execute(LabAction.TETO_ENSAIO); r.execute(LabAction.TETO_ENSAIO)
        assertEquals(1, sent.size)
        assertEquals("teto_ensaio", sent[0].operation)
        assertTrue(sent[0].url.endsWith("/android/lab/teto-ensaio"))
        assertFalse(sent[0].includeSignals)
        assertTrue(logged.any { it.startsWith("Ensaio do teto HTTP 401 [step-up-required] operacao=teto_ensaio") })
        assertTrue(logged.last().startsWith("Ensaio do teto ERRO ja-avaliada-nesta-instalacao"))
    }

    @Test fun ensaioDoTetoRecusaProdSemChamarOSdkNemARede() {
        val port = FakePort(); val r = LabRunner(port, log) { config("prod") }
        r.execute(LabAction.TETO_ENSAIO)
        assertTrue(port.calls.none { it == "initialize" || it == "enroll" || it.startsWith("post") })
        assertTrue(logged.any { it.contains("RECUSADO-ambiente-nao-hml") })
    }

    @Test fun ensaioDoTetoDepoisDeResetPodeAvaliarDeNovo() {
        val port = FakePort(); val r = LabRunner(port, log) { config() }
        r.execute(LabAction.TETO_ENSAIO); r.execute(LabAction.RESET); r.execute(LabAction.TETO_ENSAIO)
        assertEquals(2, port.calls.count { it == "post teto-ensaio signals=false" })
    }

    @Test fun modoDeLancamentoLabteto() {
        assertEquals(LaunchMode.CAP_REHEARSAL, LaunchMode.from { it == "labteto" })
        assertEquals(LaunchMode.POLICY, LaunchMode.from { it == "labpolicy" })
        assertEquals(LaunchMode.NONE, LaunchMode.from { false })
    }

    @Test fun adulteracaoEReplayReusamAAssinaturaAntiga() {
        val port = FakePort(); val r = LabRunner(port, log) { config() }
        r.execute(LabAction.TAMPER) // sem requisição prévia: recusa do próprio laboratório
        assertTrue(logged.last().contains("ERRO rode-antes-POST-assinado-valido"))
        r.execute(LabAction.SIGNED_OK); r.execute(LabAction.TAMPER); r.execute(LabAction.REPLAY)
        assertEquals(listOf("signFrozen", "sendFrozen override=false", "sendFrozen override=true", "sendFrozen override=false"), port.calls)
    }

    @Test fun recusaProdAntesDeCriarOSdk() {
        for (env in listOf("prod", "hml-2", "Hml")) {
            val port = FakePort()
            val r = LabRunner(port, log) { LabConfig.parse(configJson(env)) }
            r.execute(LabAction.INITIALIZE)
            assertTrue("sem chamada ao SDK para $env", port.calls.isEmpty())
            assertTrue(logged.last(), logged.last().startsWith("Inicializar ERRO RECUSADO-ambiente-nao-hml"))
        }
        val rp = FakePort(); val run = LabRunner(rp, log) { config("prod") }
        run.execute(LabAction.RUN_POLICY); run.execute(LabAction.RUN_ALL)
        assertTrue(rp.calls.none { it == "initialize" || it == "enroll" || it.startsWith("post") })
    }

    private fun configJson(env: String) = """{"organization":"a","app":"b","environment":"$env","enrollmentUrl":"https://h/x/installations","allowedHost":"h","challengeUrl":"https://h/c","labBase":"https://h/lab"}"""

    @Test fun urlDeProdEConfigDeExemploSaoRecusadas() {
        for (url in listOf("https://h/v1/o/a/prod/installations", "https://prod.h/x")) {
            val c = LabConfig.parse(configJson("hml").replace("https://h/x/installations", url))
            try { c.requireHml(); fail(url) } catch (e: LabFailure) { assertEquals(LabConfig.REFUSED_ENVIRONMENT, e.code) }
        }
        try { LabConfig.parse(configJson("hml").replace("\"h\"", "\"api.hml.example\"")).requireHml(); fail() } catch (e: LabFailure) { assertEquals("config-de-exemplo", e.code) }
        config().requireHml()
    }

    @Test fun eventosInicializamEInscrevemSozinhos() {
        val port = FakePort(); val r = LabRunner(port, log) { config() }
        r.execute(LabAction.RUN_POLICY)
        assertEquals(listOf("initialize", "state", "fetchChallenge", "enroll"), port.calls.take(4))
        val ids = logged.map { it.substringBefore(' ') }.filter { it.matches(Regex("E\\d\\d[ab]?")) }
        assertEquals(listOf("E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08a", "E08b", "E09", "E10", "E11", "E12", "E13", "E14", "E15"), ids)
        assertTrue(logged.any { it.startsWith("E01 HTTP 401 [proof-required]") })
        // E04 a E07 levam os sinais; E03 e as repetíveis não.
        assertEquals(4, port.calls.count { it == "post basica signals=true" || it == "post sensivel signals=true" || it == "post transferir signals=true" })
    }

    @Test fun eventosParamSeOAmbienteNaoFicaPronto() {
        val port = FakePort().apply { failOn = "fetchChallenge" }
        LabRunner(port, log) { config() }.execute(LabAction.RUN_POLICY)
        assertTrue(logged.any { it.startsWith("EVENTOS DAS POLÍTICAS ERRO") })
        assertTrue(port.calls.none { it.startsWith("post") })
    }

    @Test fun fumacaD22ImprimeAsLinhasDoProtocolo() {
        LabRunner(FakePort(), log) { config() }.execute(LabAction.SMOKE)
        assertEquals(listOf(
            "SMOKE android initialize OK", "SMOKE android state OK", "SMOKE android collectSignals OK",
            "SMOKE android collectSignalsSnapshot OK", "SMOKE android sessionId OK", "SMOKE android DONE"), smoke)
    }

    @Test fun erroDoSdkViraLinhaComCodigoSemMensagem() {
        val port = FakePort().apply { failOn = "renewSession" }
        LabRunner(port, log) { config() }.execute(LabAction.RENEW)
        assertEquals("Renovar sessão ERRO HostNotAllowed", logged.last())
    }
}

class LabLogTest {
    @Test fun linhaTemOFormatoEscopadoEMantemAs40Ultimas() {
        val out = ArrayList<String>(); val file = ArrayList<String>()
        val log = LabLog(logcat = { out.add(it) }, persist = { file.add(it) }, now = { "12:00:00" })
        log.line("Estado", "OK", "Enrolled")
        assertEquals(listOf("Estado OK Enrolled"), out)
        assertEquals(listOf("12:00:00 SentomaruLab Estado OK Enrolled"), file)
        repeat(60) { log.line("B$it", "OK") }
        assertEquals(40, log.visible().size)
        assertEquals("B59 OK", log.visible().last())
    }

    @Test fun logNaoCarregaValorSecreto() {
        val out = ArrayList<String>(); val file = ArrayList<String>()
        val log = LabLog(logcat = { out.add(it) }, persist = { file.add(it) })
        val sessionId = "0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77"
        val key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexampleexampleexample0123456789ab=="
        val sig = "sig1=:MEUCIQDexampleSignatureValueThatIsLong0123456789abcdef:"
        val challenge = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq8s="
        log.line("Enroll", "OK", "sessionId=$sessionId chave=$key assinatura=$sig desafio=$challenge Bearer abc.def.ghi")
        log.smoke("SMOKE android sessionId OK $sessionId")
        val all = out.joinToString("\n") + file.joinToString("\n")
        for (secret in listOf(sessionId, key, sig, challenge, "abc.def.ghi", "MEUCIQD")) assertFalse(secret, all.contains(secret))
        assertTrue(all.contains("[oculto]"))
    }

    @Test fun tiposSensiveisNaoExpoemValorNoToString() {
        val c = LabChallenge("0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77", "tokentokentokentoken", "AAAA", 1)
        assertFalse(c.toString().contains("tokentoken"))
        assertFalse(c.toString().contains("0b9f2c1e"))
        assertFalse(LabSigned("u", ByteArray(0), listOf("Signature" to "segredo")).toString().contains("segredo"))
        assertFalse(config().toString().contains("exemplos-hml"))
    }
}

class LabCoreTest {
    @Test fun desafioViraObjetoComOsQuatroCampos() {
        val json = """{"challengeId":"0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77","challenge":"abc","attestationChallenge":"AAAA","expiresAt":"2026-11-18T12:00:00Z"}"""
        val c = LabChallenge.fromResponse(json)
        assertEquals("0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77", c.id)
        assertEquals("abc", c.token)
        assertEquals("AAAA", c.attestationChallengeB64)
        assertEquals(java.time.Instant.parse("2026-11-18T12:00:00Z").toEpochMilli(), c.expiresAtEpochMs)
        try { LabChallenge.fromResponse("""{"challengeId":"x"}"""); fail() } catch (e: LabFailure) { assertEquals("desafio-incompleto", e.code) }
        try { LabChallenge.fromResponse("\"so-uma-string\""); fail() } catch (e: LabFailure) { assertEquals("desafio-incompleto", e.code) }
    }

    @Test fun configuracaoDerivaAsRotasDeSessaoEReatestacao() {
        val c = config()
        assertEquals("https://exemplos-hml.sentomaru.com.br/android/integrity/v1/poc-eval/lab-android/hml/sessions", c.renewalUrl)
        assertTrue(c.reattestationChallengeUrl.endsWith("/hml/reattestations/challenges"))
        assertTrue(c.reattestationSubmitUrl.endsWith("/hml/reattestations"))
        assertEquals("lab", c.demoUser)
        assertEquals("https://exemplos-hml.sentomaru.com.br/android/lab/basica", c.signedUrl)
        try { LabConfig.parse("{}"); fail() } catch (e: LabFailure) { assertTrue(e.code.startsWith("config-sem-")) }
    }

    @Test fun argumentoDeLancamento() {
        assertEquals(LaunchMode.NONE, LaunchMode.from { false })
        assertEquals(LaunchMode.AUTO, LaunchMode.from { it == "labauto" })
        assertEquals(LaunchMode.POLICY, LaunchMode.from { true })
    }

    @Test fun recusaDoServidorSoAceitaTokenCurto() {
        assertEquals("proof-required", LabJson.serverCode("""{"code":"proof-required"}"""))
        assertEquals(null, LabJson.serverCode("""{"code":"texto livre com espaço e dados"}"""))
        assertEquals(null, LabJson.serverCode(null))
    }
}

class LabMobile01Test {
    private val logged = ArrayList<String>()
    private val log = LabLog(logcat = { logged.add(it) }, persist = {}, smokeSink = {})

    private class NetPort(private val failures: Int) : LabPort by FakePort() {
        var state = "Enrolled"
        var signs = 0
        var sends = 0
        var offlineLeft = failures
        override fun state(): String = state
        override fun hasSessionId(): Boolean = true
        override fun signFrozen(request: LabRequest): LabSigned {
            signs++
            return LabSigned(request.url, request.body.toByteArray(), listOf("Signature-Input" to "sig1=(\"@method\");nonce=\"n$signs\";keyid=\"k\""))
        }
        private var delivered = HashSet<String>()
        override fun sendFrozen(signed: LabSigned, bodyOverride: ByteArray?): LabPost {
            sends++
            if (offlineLeft > 0) { offlineLeft--; throw java.io.IOException("sem rede") }
            val n = signed.headers.first().second
            return if (!delivered.add(n)) LabPost(409, "replay") else LabPost(200, null)
        }
    }

    @Test fun retomadaNaoInscreveEPostaComAMesmaIdentidade() {
        val port = NetPort(0)
        LabRunner(port, log) { config() }.apply { pause = {} }.execute(LabAction.RESUME_CHECK)
        assertTrue(logged.last(), logged.last().startsWith("Retomada HTTP 200") && "estado=Enrolled" in logged.last() && "sem novo enroll" in logged.last())
    }

    @Test fun retomadaSemInscricaoEErroEPassoNaoInscreve() {
        val port = NetPort(0).also { it.state = "EnrollmentRequired" }
        LabRunner(port, log) { config() }.apply { pause = {} }.execute(LabAction.RESUME_CHECK)
        assertTrue(logged.last(), logged.last().startsWith("Retomada ERRO estado-EnrollmentRequired"))
        assertEquals(0, port.sends)
    }

    @Test fun quedaDeRedeReassinaComNonceNovoEOReenvioEReplay() {
        val port = NetPort(2); val pauses = ArrayList<Long>()
        LabRunner(port, log) { config() }.apply { pause = { pauses.add(it) } }.execute(LabAction.OFFLINE_RETRY)
        val line = logged.last()
        assertTrue(line, line.startsWith("Rede queda e volta HTTP 200") && "tentativas_sem_rede=2" in line && "nonce_novo=sim" in line && "HTTP 409 [replay]" in line)
        assertEquals(3, port.signs) // uma assinatura por tentativa, nunca o mesmo pedido reenviado
        assertEquals(listOf(3000L, 3000L), pauses)
    }

    @Test fun redeQueNuncaCaiuNaoProvaNada() {
        LabRunner(NetPort(0), log) { config() }.apply { pause = {} }.execute(LabAction.OFFLINE_RETRY)
        assertTrue(logged.last(), logged.last().startsWith("Rede queda e volta ERRO RedeNaoCaiu"))
    }

    @Test fun redeQueNaoVoltaTerminaComErro() {
        LabRunner(NetPort(1000), log) { config() }.apply { pause = {} }.execute(LabAction.OFFLINE_RETRY)
        assertTrue(logged.last(), logged.last().startsWith("Rede queda e volta ERRO RedeNaoVoltou-IOException"))
    }
}


/** O resumo do roteiro completo só diz OK quando nenhum passo está em ERRO; lista os passos em ERRO e conta os N/A. */
class LabResumoRoteiroTest {
    private val logged = ArrayList<String>()
    private val log = LabLog(logcat = { logged.add(it) }, persist = {})

    @Test fun passoEmErroFazOResumoSerErroEListaOPasso() {
        val port = FakePort().apply { failOn = "renewSession" }
        LabRunner(port, log) { config() }.execute(LabAction.RUN_ALL)
        val last = logged.last()
        assertTrue(last, last.startsWith("ROTEIRO COMPLETO ERRO"))
        assertTrue(last, last.contains("Renovar sessão"))
        assertTrue(last, Regex("N/A=\\d+").containsMatchIn(last))
    }

    @Test fun semErroOResumoEOkEContaOsNaoAplicaveis() {
        LabRunner(FakePort(), log) { config() }.execute(LabAction.RUN_ALL)
        val last = logged.last()
        assertTrue(last, last.startsWith("ROTEIRO COMPLETO OK"))
        assertTrue(last, Regex("N/A=\\d+").containsMatchIn(last))
    }
}
