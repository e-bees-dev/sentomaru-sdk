package br.com.ebees.sentomaru.lab

import br.com.ebees.sentomaru.kmp.EnrollmentChallenge
import br.com.ebees.sentomaru.kmp.EnrollmentGrant
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.SentomaruException
import br.com.ebees.sentomaru.kmp.signWithSignals

/** Resposta HTTP do laboratório: status e corpo como texto (o corpo só é lido para o `code` curto do servidor). */
class LabReply(val status: Int, val body: String)

/** HTTP próprio do lab (`expect`/`actual`: HttpURLConnection no Android, NSURLSession no iOS). Não é função do módulo KMP. */
interface LabHttp {
    suspend fun post(url: String, headers: Map<String, String>, body: ByteArray): LabReply
}

/** O que a reatestação do Android mostra ao lab: só nomes e estados do servidor (palavras dele), nenhum desafio, token ou chave. */
interface LabReattest {
    suspend fun due(): Boolean
    /** Roda o fluxo se estiver devida; devolve o resultado em texto curto (`Completed hardwareStatus=… attestationStatus=…`, `NotNow …`, `Refused …`). */
    suspend fun reattestIfDue(): String
}

/** A parte da reatestação que só existe no Android (K8, `ReattestationCapable` e `AndroidReattestationConfig` ficam em `androidMain` do módulo). */
interface LabReattestPlatform {
    /** Cria o cliente com as rotas de reatestação do consumidor. */
    fun createClient(config: SentomaruConfig, routes: LabReattestRoutes): SentomaruClient
    /** A capacidade do cliente criado por [createClient], ou null se ele não a tem. */
    fun capabilityOf(client: SentomaruClient): LabReattest?
}

/** Uma palavra curta de estado do servidor (`device_attested`, `verified`, `software`, `none`…); qualquer outra coisa vira `?` e nunca vai ao log. */
internal fun statusWord(value: String): String = if (value.length in 1..40 && value.all { it.isLetterOrDigit() || it == '_' || it == '-' || it == '.' }) value else "?"

class LabPost(val status: Int, val code: String?)

/** Requisição já assinada (cabeçalhos e corpo congelados). Nenhum valor sai em [toString]. */
class LabSigned(val url: String, val body: ByteArray, val headers: Map<String, String>) {
    override fun toString(): String = "LabSigned(valores omitidos)"
    fun headerNames(): List<String> = headers.keys.toList()
}

enum class LabGroup(val title: String) { LIFECYCLE("Ciclo de vida"), SIGNALS("Sinais do aparelho"), SIGNED("Requisições assinadas"), ALL("Roteiros") }

enum class LabAction(val label: String, val group: LabGroup) {
    INITIALIZE("Inicializar", LabGroup.LIFECYCLE),
    STATE("Estado / motivo de re-inscrição", LabGroup.LIFECYCLE),
    ENROLL("Enroll", LabGroup.LIFECYCLE),
    ROTATE("Rotacionar chave", LabGroup.LIFECYCLE),
    RENEW("Renovar sessão", LabGroup.LIFECYCLE),
    REATTEST_DUE("Reatestação devida?", LabGroup.LIFECYCLE),
    RESET("Resetar", LabGroup.LIFECYCLE),
    SMOKE("Executar fumaça D22", LabGroup.LIFECYCLE),
    COLLECT_SIGNALS("Coletar sinais", LabGroup.SIGNALS),
    SNAPSHOT_RASP("Snapshot com RASP", LabGroup.SIGNALS),
    SNAPSHOT_WRONG_SIGNER("Snapshot com assinatura do app trocada", LabGroup.SIGNALS),
    SIGNED_OK("POST assinado válido", LabGroup.SIGNED),
    TAMPER("Corpo adulterado depois de assinar", LabGroup.SIGNED),
    REPLAY("Repetir a mesma requisição", LabGroup.SIGNED),
    BURST("Rajada de 20 assinadas", LabGroup.SIGNED),
    WRONG_HOST("Assinar para outro host", LabGroup.SIGNED),
    RUN_ALL("Executar roteiro completo", LabGroup.ALL),
    RUN_POLICY("Executar os eventos das políticas", LabGroup.ALL),
}

/**
 * Tudo que o botão faz, sobre um [SentomaruClient] e um [LabHttp] (o teste usa duplos; os dois hosts usam os reais). Uma implementação
 * para as duas plataformas (kmp-desenho §14.1). O cliente é criado só depois de [LabConfig.requireHml]: `prod` é recusado antes do SDK.
 *
 * Só nomes e resultados vão para o log. Nada daqui foi executado em aparelho nem contra o HML.
 */
class LabRunner(
    private val configProvider: () -> LabConfig,
    private val clientFactory: (SentomaruConfig) -> SentomaruClient,
    private val http: LabHttp,
    private val log: LabLog,
    private val reattestPlatform: LabReattestPlatform? = null,
    private val operationId: () -> String = { "lab-" + (0 until 12).map { "0123456789abcdef"[kotlin.random.Random.nextInt(16)] }.joinToString("") },
) {
    private var client: SentomaruClient? = null
    private var config: LabConfig? = null
    private var lastSigned: LabSigned? = null

    companion object {
        const val WRONG_DIGEST = "0000000000000000000000000000000000000000000000000000000000000000"
        const val OTHER_HOST_URL = "https://example.com/lab"
        const val BURST_SIZE = 20
        private const val GRANT_FIELDS = "installationId,keyId,sessionId,hardwareStatus,attestationStatus"
    }

    suspend fun execute(action: LabAction) {
        when (action) {
            LabAction.INITIALIZE -> step("Inicializar") { initialize(); "OK" to "" }
            LabAction.STATE -> step("Estado") { "OK" to (sdk().state().name + " (motivo de re-inscrição: Unimplemented no KMP)") }
            LabAction.ENROLL -> step("Enroll") { "OK" to enroll() }
            LabAction.ROTATE -> step("Rotacionar chave") { "OK" to rotate() }
            LabAction.RENEW -> step("Renovar sessão") { sdk().renewSession(); "OK" to "" }
            // A reatestação existe só no Android (K8, ReattestationCapable) e fora da API comum: o lab a liga com as rotas do config (L21b).
            LabAction.REATTEST_DUE -> step("Reatestação devida") {
                val (cap, why) = reattestation()
                if (cap == null) (if (why.startsWith("N/A")) "N/A" else "Unimplemented") to why.substringAfter(": ") else "OK" to "devida=${cap.due()}"
            }
            LabAction.RESET -> step("Resetar") { sdk().reset(); lastSigned = null; "OK" to "o próximo enroll cria identidade nova" }
            LabAction.SMOKE -> smoke()
            LabAction.COLLECT_SIGNALS -> step("Coletar sinais") { "OK" to "${sdk().collectSignals().size} sinal(is)" }
            LabAction.SNAPSHOT_RASP -> step("Snapshot RASP") { "OK" to snapshot(rasp = true, signers = cfg().expectedSignerDigest?.let { listOf(it) }) }
            LabAction.SNAPSHOT_WRONG_SIGNER -> step("Snapshot assinatura trocada") {
                "OK" to snapshot(rasp = true, signers = listOf(WRONG_DIGEST)) + " (o sinal de assinatura deve divergir)"
            }
            LabAction.SIGNED_OK -> step("POST assinado válido") { signedOk() }
            LabAction.TAMPER -> step("Corpo adulterado") { tamper() }
            LabAction.REPLAY -> step("Repetir requisição") { replay() }
            LabAction.BURST -> step("Rajada de 20") { burst() }
            LabAction.WRONG_HOST -> step("Assinar para outro host") { wrongHost() }
            LabAction.RUN_ALL -> runAll()
            LabAction.RUN_POLICY -> runPolicyEvents()
        }
    }

    // ---- infraestrutura -------------------------------------------------------------------------------------------

    private fun cfg(): LabConfig = config ?: configProvider().also { config = it }

    private fun sdk(): SentomaruClient = client ?: throw LabFailure("inicialize-antes")

    private fun initialize() {
        val c = cfg()
        c.requireHml() // só HML: recusa antes de criar o SDK
        val sdkConfig = SentomaruConfig(c.organization, c.app, c.environment, setOf(c.allowedHost), c.enrollmentUrl, renewalUrl = c.renewalUrl)
        val routes = c.reattest
        client = if (routes != null && reattestPlatform != null) reattestPlatform.createClient(sdkConfig, routes) else clientFactory(sdkConfig)
    }

    /** Reatestação: só com plataforma que a tem (Android) e rotas no config. Texto do porquê quando não há. */
    private fun reattestation(): Pair<LabReattest?, String> {
        if (reattestPlatform == null) return null to "Unimplemented: fora da API comum do KMP (iOS não tem reatestação)"
        if (cfg().reattest == null) return null to "N/A: o config não traz reattestChallengeUrl e reattestSubmitUrl"
        val cap = reattestPlatform.capabilityOf(sdk()) ?: return null to "N/A: o cliente não é ReattestationCapable"
        return cap to ""
    }

    private fun codeOf(e: Throwable): String = when (e) {
        is SentomaruException -> e.code
        is LabFailure -> e.code
        else -> e::class.simpleName ?: "Erro"
    }

    private suspend fun step(name: String, body: suspend () -> Pair<String, String>): Boolean = try {
        val (outcome, detail) = body(); log.line(name, outcome, detail); outcome.startsWith("OK") || outcome.startsWith("HTTP")
    } catch (e: Throwable) {
        log.line(name, "ERRO " + codeOf(e)); false
    }

    private suspend fun ensureReady(): Boolean {
        if (client == null && !step("Inicializar") { initialize(); "OK" to "(automático)" }) return false
        val st = try { sdk().state().name } catch (e: Throwable) { log.line("Estado", "ERRO " + codeOf(e)); return false }
        if (st == "Enrolled") return true
        return step("Enroll") { "OK" to "(automático) " + enroll() }
    }

    private fun demoHeaders(c: LabConfig) = mapOf("X-Demo-User" to c.demoUser, "Content-Type" to "application/json")

    private suspend fun fetchChallenge(): EnrollmentChallenge {
        val c = cfg()
        val r = http.post(c.challengeUrl, demoHeaders(c), "{}".encodeToByteArray())
        if (r.status !in 200..299) throw LabFailure("desafio-HTTP-${r.status}")
        val ch = LabChallenge.fromResponse(r.body)
        return EnrollmentChallenge(ch.id, ch.token, ch.attestationChallenge, ch.expiresAtEpochMs)
    }

    /** Os dois estados do servidor (`hardwareStatus`, `attestationStatus`) são palavras de um conjunto curto, não segredo: vão para o log com o valor. */
    private fun grantText(g: EnrollmentGrant): String =
        "campos: $GRANT_FIELDS; hardwareStatus=${statusWord(g.hardwareStatus)} attestationStatus=${statusWord(g.attestationStatus)}"

    private suspend fun enroll(): String = grantText(sdk().enroll(fetchChallenge()))

    private suspend fun rotate(): String = grantText(sdk().rotate(fetchChallenge()))

    private suspend fun snapshot(rasp: Boolean, signers: List<String>?): String {
        val s = sdk().collectSignalsSnapshot(rasp, signers)
        return "${s.observations.size} sinal(is), durationMs=${s.durationMs}, campos: collectedAt,durationMs,observations"
    }

    // ---- requisições assinadas ------------------------------------------------------------------------------------

    private class Req(
        val url: String, val body: String, val operation: String,
        val signals: Boolean = false, val wrongSigner: List<String>? = null, val operationId: String? = null,
    )

    private suspend fun signFrozen(r: Req): LabSigned {
        val c = cfg()
        val opt = if (r.operationId != null) mapOf("x-sentomaru-operation-id" to r.operationId) else emptyMap()
        val bytes = r.body.encodeToByteArray()
        val signed = if (r.signals) {
            sdk().signWithSignals("POST", r.url, r.operation, bytes, opt, rasp = true, expectedSignerDigests = r.wrongSigner ?: c.expectedSignerDigest?.let { listOf(it) })
        } else {
            sdk().sign("POST", r.url, r.operation, bytes, opt)
        }
        return LabSigned(r.url, bytes, signed.headers + demoHeaders(c) + opt)
    }

    private suspend fun sendFrozen(s: LabSigned, body: ByteArray?): LabPost {
        val rep = http.post(s.url, s.headers, body ?: s.body)
        return LabPost(rep.status, LabJson.serverCode(rep.body))
    }

    private suspend fun post(r: Req): LabPost = sendFrozen(signFrozen(r), null)

    private suspend fun postUnsigned(url: String, body: String): LabPost {
        val rep = http.post(url, demoHeaders(cfg()), body.encodeToByteArray())
        return LabPost(rep.status, LabJson.serverCode(rep.body))
    }

    private fun httpOutcome(p: LabPost) = "HTTP ${p.status}" to (p.code?.let { "[$it]" } ?: "")

    private suspend fun signedOk(): Pair<String, String> {
        val c = cfg()
        val signed = signFrozen(Req(c.signedUrl, "{\"lab\":\"ok\"}", c.operation))
        lastSigned = signed
        val (o, d) = httpOutcome(sendFrozen(signed, null))
        return o to ("$d cabeçalhos: ${signed.headerNames().joinToString(",")} (esperado: HTTP 2xx)").trim()
    }

    private suspend fun tamper(): Pair<String, String> {
        val signed = lastSigned ?: throw LabFailure("rode-antes-POST-assinado-valido")
        val (o, d) = httpOutcome(sendFrozen(signed, "{\"lab\":\"ADULTERADO\"}".encodeToByteArray()))
        return o to "$d (esperado: recusa, assinatura inválida)".trim()
    }

    private suspend fun replay(): Pair<String, String> {
        val signed = lastSigned ?: throw LabFailure("rode-antes-POST-assinado-valido")
        val (o, d) = httpOutcome(sendFrozen(signed, null))
        return o to "$d (esperado: recusa por repetição)".trim()
    }

    private suspend fun burst(): Pair<String, String> {
        val c = cfg()
        var ok = 0; var refused = 0
        repeat(BURST_SIZE) { i -> if (post(Req(c.signedUrl, "{\"lab\":\"burst$i\"}", c.operation)).status in 200..299) ok++ else refused++ }
        return "OK" to "$ok aceitas, $refused recusadas"
    }

    private suspend fun wrongHost(): Pair<String, String> {
        // O SDK deve recusar antes de assinar: a exceção vira "ERRO <código>", o resultado esperado (o código real é registrado, não presumido).
        post(Req(OTHER_HOST_URL, "{}", cfg().operation))
        return "ERRO" to "assinou (inesperado: o SDK devia recusar)"
    }

    // ---- roteiros -------------------------------------------------------------------------------------------------

    private suspend fun runAll() {
        if (!step("Inicializar") { initialize(); "OK" to "" }) { log.line("ROTEIRO", "ERRO", "parou na inicialização"); return }
        val order = listOf(
            LabAction.STATE, LabAction.ENROLL, LabAction.STATE, LabAction.COLLECT_SIGNALS, LabAction.SNAPSHOT_RASP,
            LabAction.SNAPSHOT_WRONG_SIGNER, LabAction.RENEW, LabAction.REATTEST_DUE, LabAction.SIGNED_OK, LabAction.TAMPER,
            LabAction.REPLAY, LabAction.BURST, LabAction.WRONG_HOST, LabAction.ROTATE,
        )
        val mark = log.mark()
        for (a in order) execute(a)
        val (outcome, detail) = LabLog.summary(log.since(mark))
        log.line("ROTEIRO COMPLETO", outcome, detail)
    }

    private suspend fun event(id: String, what: String, expected: String, run: suspend () -> String) {
        val got = try { run() } catch (e: Throwable) { "ERRO " + codeOf(e) }
        log.line(id, got, "$what (esperado: $expected)")
    }

    private fun http(p: LabPost) = "HTTP ${p.status}" + (p.code?.let { " [$it]" } ?: "")

    private suspend fun runPolicyEvents() {
        log.line("EVENTOS DAS POLÍTICAS", "OK", "confira cada um no Console de HML")
        if (!ensureReady()) { log.line("EVENTOS DAS POLÍTICAS", "ERRO", "parou: ambiente não está pronto (inicializar/enroll)"); return }
        val c = cfg()
        fun url(route: String) = "${c.labBase}/$route"
        fun body(op: String) = "{\"lab\":\"$op\"}"
        fun req(route: String, op: String, signals: Boolean = false, wrong: List<String>? = null, opId: String? = null) =
            Req(url(route), body(op), op, signals, wrong, opId)

        event("E01", "sem prova em operação ZeroTrust", "401 proof-required") { http(postUnsigned(url("basica"), body("lab_basica"))) }
        event("E02", "telemetria sem prova (Observe)", "200, registrada como desprotegida") { http(postUnsigned(url("observar"), body("lab_observar"))) }
        event("E03", "assinada válida, sem sinais", "200 (allow)") { http(post(req("basica", "lab_basica"))) }
        event("E04", "assinada com sinais RASP", "200 em aparelho saudável") { http(post(req("basica", "lab_basica", signals = true))) }
        event("E05", "assinatura do app trocada nos sinais (repack)", "403 APP_SIGNING_DIGEST_MISMATCH") {
            http(post(req("basica", "lab_basica", signals = true, wrong = listOf(WRONG_DIGEST))))
        }
        event("E06", "operação sensível com sinais", "200 com hardware; 403 HARDWARE_ATTESTATION_REQUIRED sem") {
            http(post(req("sensivel", "lab_sensivel", signals = true)))
        }
        event("E07", "alto valor (transferir) com sinais", "200 ou challenge conforme a política") {
            http(post(req("transferir", "lab_transferir", signals = true)))
        }
        val opId = operationId()
        event("E08a", "repetível, 1ª admissão", "200 primeiraAdmissao=true") { http(post(req("repetivel", "lab_repetivel", opId = opId))) }
        event("E08b", "repetível, mesma operação (replay legítimo)", "200 primeiraAdmissao=false") { http(post(req("repetivel", "lab_repetivel", opId = opId))) }
        event("E09", "corpo adulterado depois de assinar", "401 assinatura inválida") {
            val s = signFrozen(req("basica", "lab_basica"))
            http(sendFrozen(s, body("ADULTERADO").encodeToByteArray()))
        }
        event("E10", "mesma requisição reenviada (replay)", "409 replay") {
            val s = signFrozen(req("basica", "lab_basica"))
            val first = sendFrozen(s, null); val second = sendFrozen(s, null)
            "1ª HTTP ${first.status}, reenvio " + http(second)
        }
        event("E11", "rajada de 20 assinadas", "aceitas; o limite do servidor pode recusar") {
            var ok = 0; var no = 0
            repeat(BURST_SIZE) { if (post(req("basica", "lab_basica")).status in 200..299) ok++ else no++ }
            "OK $ok aceitas, $no recusadas"
        }
        event("E12", "assinar para host fora da lista", "recusa do SDK antes de assinar") { post(Req(OTHER_HOST_URL, "{}", "lab_basica")); "assinou (inesperado)" }
        event("E13", "rotação de chave", "OK, chave nova") { rotate(); "OK" }
        event("E14", "reset + novo enroll x3", "3 instalações novas") { repeat(3) { sdk().reset(); enroll() }; "OK 3 enrolls" }
        event("E15", "reatestação", "Completed no Android com as rotas; Unimplemented/N/A sem elas") {
            val (cap, why) = reattestation()
            if (cap == null) why.substringBefore(":") else cap.reattestIfDue()
        }
        log.line("FIM DOS EVENTOS", "OK", "os que dependem do aparelho (root, depurador, emulador, hook) estão no roteiro")
    }

    // ---- fumaça D22 -----------------------------------------------------------------------------------------------

    private suspend fun smoke() {
        suspend fun one(method: String, call: suspend () -> Unit) {
            try { call(); log.smoke("SMOKE kmp $method OK") } catch (e: Throwable) { log.smoke("SMOKE kmp $method FAIL " + codeOf(e)) }
        }
        one("initialize") { initialize() }
        one("state") { sdk().state() }
        one("collectSignals") { sdk().collectSignals() }
        one("collectSignalsSnapshot") { sdk().collectSignalsSnapshot(false, null) }
        one("sessionId") { sdk().sessionId() }
        log.smoke("SMOKE kmp DONE")
        log.line("Fumaça D22", "OK", "concluída (ver a tag ${LabLog.SMOKE_TAG})")
    }
}
