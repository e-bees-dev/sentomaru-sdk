package br.com.ebees.sentomaru.eventlab

import br.com.ebees.sentomaru.core.SentomaruException
import java.io.IOException
import java.util.UUID

class LabRequest(
    val url: String, val body: String, val operation: String,
    val includeSignals: Boolean = false, val wrongSigner: List<String>? = null, val operationId: String? = null,
)

/** Requisição já assinada (cabeçalhos e corpo congelados). Nenhum valor sai em [toString]. */
class LabSigned(val url: String, val body: ByteArray, val headers: List<Pair<String, String>>) {
    override fun toString(): String = "LabSigned(valores omitidos)"
    fun headerNames(): List<String> = headers.map { it.first }
}

class LabPost(val status: Int, val code: String?)

/** Tudo que toca o SDK ou a rede. A implementação real fica em [LabSdk]; o teste usa um duplo. */
interface LabPort {
    /** Só para medir (MOBILE-01): resumo curto e não reversível da sessão atual, para comparar antes e depois; nunca registrado. */
    fun sessionFingerprint(): String? = null

    /** Só para medir: quantas tentativas de rede o SDK fez (transporte do enroll/renovação e interceptor das requisições assinadas). */
    fun attempts(): Int = 0

    fun initialize(config: LabConfig)
    fun state(): String
    fun reenrollmentReason(): String?
    fun fetchChallenge(): LabChallenge
    fun enroll(challenge: LabChallenge): List<String>
    fun rotate(challenge: LabChallenge): List<String>
    fun renewSession()
    fun reattestationDue(): Boolean
    fun reattest(): String
    fun reset()
    fun collectSignals(): Int
    fun snapshot(rasp: Boolean, expectedSigners: List<String>?): List<String>
    fun hasSessionId(): Boolean
    /**
     * Fabricante, modelo, nível de API e o que o chaveiro de hardware atesta (níveis de segurança da atestação de uma chave de teste
     * local, TEE e StrongBox), em linhas de códigos fixos. Sem rede; nunca o desafio, a chave ou o certificado inteiro.
     */
    fun deviceInfo(): List<String>
    /**
     * D-19: [runs] coletas de `root_indicated` e `native_instrumentation` do SDK; devolve linhas de códigos fixos (resumo por sinal,
     * estado e chaves de `detail`; custo em ms). Sem rede, sem configuração. Nenhum caminho, nome de thread, pid ou endereço.
     */
    fun d19Probe(runs: Int): List<String>
    /** Envia pelo interceptor do SDK (assina, monta `x-sentomaru-signals` com `includeSignals`, renova a sessão). */
    fun post(request: LabRequest): LabPost
    fun signFrozen(request: LabRequest): LabSigned
    fun sendFrozen(signed: LabSigned, bodyOverride: ByteArray?): LabPost
    fun postUnsigned(url: String, body: String): LabPost
}

enum class LabGroup(val title: String) {
    LIFECYCLE("Ciclo de vida"),
    DEVICE("Aparelho e atestação (sem rede)"),
    SIGNALS("Sinais do aparelho (root/jailbreak, depurador, emulador, hook)"),
    SIGNED("Requisições assinadas (o servidor decide)"),
    D19("D-19 instrumentação nativa (sem rede; N=20 por linha da matriz)"),
}

/** Um botão por ação. A ordem é a da tela (duas colunas por grupo). */
/** [d19Line]: identificador da linha da matriz D-19 (matriz adversarial D-19 do projeto), o mesmo formato do iOS; nulo nas outras ações. */
enum class LabAction(val label: String, val group: LabGroup, val d19Line: String? = null) {
    INITIALIZE("Inicializar", LabGroup.LIFECYCLE),
    STATE("Estado / motivo de re-inscrição", LabGroup.LIFECYCLE),
    ENROLL("Enroll (desafio)", LabGroup.LIFECYCLE),
    ROTATE("Rotacionar chave", LabGroup.LIFECYCLE),
    RENEW("Renovar sessão", LabGroup.LIFECYCLE),
    REATTEST_DUE("Reatestação devida?", LabGroup.LIFECYCLE),
    RESET("Resetar (apaga o estado)", LabGroup.LIFECYCLE),
    RESUME_CHECK("Retomada: estado e POST assinado sem novo enroll", LabGroup.LIFECYCLE),
    OFFLINE_RETRY("Rede: queda e volta (reassina com nonce novo)", LabGroup.LIFECYCLE),
    RUN_ALL("Executar roteiro completo", LabGroup.LIFECYCLE),
    RUN_POLICY("Executar TODOS os eventos das políticas", LabGroup.LIFECYCLE),
    SMOKE("Executar fumaça D22", LabGroup.LIFECYCLE),
    DEVICE_INFO("Fabricante e atestação de hardware (StrongBox/TEE)", LabGroup.DEVICE),
    COLLECT_SIGNALS("Coletar sinais", LabGroup.SIGNALS),
    SNAPSHOT_RASP("Snapshot com RASP", LabGroup.SIGNALS),
    SNAPSHOT_WRONG_SIGNER("Snapshot: assinatura do app trocada (simula repack)", LabGroup.SIGNALS),
    SIGNED_OK("POST assinado válido", LabGroup.SIGNED),
    TAMPER("Corpo adulterado depois de assinar", LabGroup.SIGNED),
    REPLAY("Repetir a mesma requisição (replay)", LabGroup.SIGNED),
    BURST("Rajada de 20 assinadas", LabGroup.SIGNED),
    WRONG_HOST("Assinar para outro host (fora da lista)", LabGroup.SIGNED),
    TETO_ENSAIO("Ensaio do teto: avaliar teto_ensaio (1x)", LabGroup.SIGNED),
    D19_CLEAN("D-19 adv-clean (aparelho limpo (linha-base))", LabGroup.D19, "adv-clean"),
    D19_FRIDA_SERVER("D-19 adv-frida-server (frida-server)", LabGroup.D19, "adv-frida-server"),
    D19_FRIDA_GADGET("D-19 adv-frida-gadget (frida-gadget)", LabGroup.D19, "adv-frida-gadget"),
    D19_FRIDA_RENAMED("D-19 adv-frida-renamed (Frida renomeado)", LabGroup.D19, "adv-frida-renamed"),
    D19_OBJECTION("D-19 adv-objection (Objection)", LabGroup.D19, "adv-objection"),
    D19_LSPOSED("D-19 adv-lsposed (LSPosed)", LabGroup.D19, "adv-lsposed"),
    D19_PTRACE("D-19 adv-ptrace (ptrace/gdbserver)", LabGroup.D19, "adv-ptrace");

    companion object {
        /** A ação da linha D-19 pedida no lançamento (`--es labd19 <linha>`); nulo se a linha não existe na matriz. */
        fun fromD19Line(line: String?): LabAction? = entries.firstOrNull { it.d19Line != null && it.d19Line == line }
    }
}

/**
 * A lógica dos botões, sem Android: cada [LabAction] vira chamadas à [LabPort] e UMA linha de log com nomes e resultados.
 * Nunca registra valor de sinal, sessionId, chave, assinatura, desafio ou token.
 */
class LabRunner(private val port: LabPort, private val log: LabLog, private val config: () -> LabConfig) {
    /** Espera entre tentativas de [LabAction.OFFLINE_RETRY]; o teste de unidade troca por uma que não dorme. */
    internal var pause: (Long) -> Unit = { Thread.sleep(it) }
    private var initialized = false
    private var lastSigned: LabSigned? = null
    private var lastBody: ByteArray = ByteArray(0)
    private var capRehearsalDone = false

    companion object {
        const val WRONG_DIGEST = "0000000000000000000000000000000000000000000000000000000000000000"
        const val OTHER_HOST_URL = "https://example.com/lab"
        const val BURST_SIZE = 20
        const val D19_RUNS = 20
        /** Espera pela volta da rede em [LabAction.OFFLINE_RETRY]: tentativa a cada [RETRY_PAUSE_MS], no máximo [RETRY_MAX] vezes. */
        const val RETRY_PAUSE_MS = 3000L
        const val RETRY_MAX = 30
        /** Operação do ensaio do teto de avisos (migração 0242, só HML) e a rota do backend do lab que a declara. */
        const val CAP_OPERATION = "teto_ensaio"
        const val CAP_ROUTE = "teto-ensaio"
    }

    fun execute(action: LabAction) {
        when (action) {
            LabAction.INITIALIZE -> step("Inicializar") { initialize(); "OK" to "" }
            LabAction.STATE -> step("Estado") {
                val st = port.state(); val why = port.reenrollmentReason()
                "OK" to (st + (if (why != null) " (motivo de re-inscrição: $why)" else ""))
            }
            LabAction.ENROLL -> step("Enroll") { "OK" to "campos: " + port.enroll(port.fetchChallenge()).joinToString(",") }
            LabAction.ROTATE -> step("Rotacionar chave") { "OK" to "campos: " + port.rotate(port.fetchChallenge()).joinToString(",") }
            LabAction.RENEW -> step("Renovar sessão") { port.renewSession(); "OK" to "" }
            LabAction.REATTEST_DUE -> step("Reatestação devida") { "OK" to port.reattestationDue().toString() }
            LabAction.RESET -> step("Resetar") { port.reset(); capRehearsalDone = false; "OK" to "o próximo enroll cria identidade nova" }
            LabAction.RESUME_CHECK -> step("Retomada") { resumeCheck() }
            LabAction.OFFLINE_RETRY -> step("Rede queda e volta") { offlineRetry() }
            LabAction.RUN_ALL -> runAll()
            LabAction.RUN_POLICY -> runPolicyEvents()
            LabAction.SMOKE -> smoke()
            LabAction.COLLECT_SIGNALS -> step("Coletar sinais") { "OK" to "${port.collectSignals()} sinal(is)" }
            LabAction.SNAPSHOT_RASP -> step("Snapshot RASP") { "OK" to "campos: " + port.snapshot(true, null).joinToString(",") }
            LabAction.SNAPSHOT_WRONG_SIGNER -> step("Snapshot assinatura trocada") {
                "OK" to "campos: " + port.snapshot(true, listOf(WRONG_DIGEST)).joinToString(",") + " (o sinal de assinatura deve divergir)"
            }
            LabAction.SIGNED_OK -> step("POST assinado válido") { signedOk() }
            LabAction.TAMPER -> step("Corpo adulterado") { tamper() }
            LabAction.REPLAY -> step("Repetir requisição") { replay() }
            LabAction.BURST -> step("Rajada de 20") { burst() }
            LabAction.WRONG_HOST -> step("Assinar para outro host") { wrongHost() }
            LabAction.TETO_ENSAIO -> capRehearsal()
            LabAction.DEVICE_INFO -> deviceInfo()
            LabAction.D19_CLEAN, LabAction.D19_FRIDA_SERVER, LabAction.D19_FRIDA_GADGET, LabAction.D19_FRIDA_RENAMED,
            LabAction.D19_OBJECTION, LabAction.D19_LSPOSED, LabAction.D19_PTRACE -> d19(action)
        }
    }

    // ---- infraestrutura -------------------------------------------------------------------------------------------

    private fun initialize() {
        val cfg = config()
        cfg.requireHml() // só HML: recusa antes de criar o SDK
        port.initialize(cfg)
        initialized = true
    }

    /** Roda [body]; devolve (resultado, detalhe) e escreve a linha. Falha vira `ERRO <código>`. Devolve se deu certo. */
    private fun step(name: String, body: () -> Pair<String, String>): Boolean = try {
        val (outcome, detail) = body(); log.line(name, outcome, detail); outcome.startsWith("OK") || outcome.startsWith("HTTP")
    } catch (e: Throwable) {
        log.line(name, "ERRO " + codeOf(e)); false
    }

    private fun codeOf(e: Throwable): String = when (e) {
        is SentomaruException -> e.error.code
        is LabFailure -> e.code
        is IOException -> "IOException"
        else -> e.javaClass.simpleName
    }

    private fun ensureReady(): Boolean {
        if (!initialized && !step("Inicializar") { initialize(); "OK" to "(automático)" }) return false
        val st = try { port.state() } catch (e: Throwable) { log.line("Estado", "ERRO " + codeOf(e)); return false }
        if (st == "Enrolled") return true
        return step("Enroll") { "OK" to "(automático) campos: " + port.enroll(port.fetchChallenge()).joinToString(",") }
    }

    // ---- requisições assinadas ------------------------------------------------------------------------------------

    private fun httpOutcome(p: LabPost) = "HTTP ${p.status}" to (p.code?.let { "[$it]" } ?: "")

    private fun signedOk(): Pair<String, String> {
        val cfg = config()
        lastBody = "{\"lab\":\"ok\"}".toByteArray()
        val signed = port.signFrozen(LabRequest(cfg.signedUrl, String(lastBody), cfg.operation))
        lastSigned = signed
        val (o, d) = httpOutcome(port.sendFrozen(signed, null))
        return o to ("$d cabeçalhos: ${signed.headerNames().joinToString(",")} (esperado: HTTP 2xx)").trim()
    }

    /**
     * Retomada depois de segundo plano ou de morte do processo: NÃO inscreve. O estado tem de continuar `Enrolled` e o POST assinado tem de
     * passar com a sessão que o SDK mantém ou renova sozinho (`signFrozen` renova se vencida). Estado diferente de `Enrolled` é erro.
     */
    private fun resumeCheck(): Pair<String, String> {
        if (!initialized) initialize()
        val st = port.state()
        if (st != "Enrolled") throw LabFailure("estado-$st")
        val session = port.hasSessionId()
        val cfg = config()
        val signed = port.signFrozen(LabRequest(cfg.signedUrl, "{\"lab\":\"retomada\"}", cfg.operation))
        val (o, d) = httpOutcome(port.sendFrozen(signed, null))
        return o to "estado=Enrolled sessao_antes=${if (session) "sim" else "nao"} sem novo enroll $d (esperado: HTTP 2xx)".trim()
    }

    /**
     * Queda e volta da rede: cada tentativa é ASSINADA DE NOVO (nonce novo); tentativa sem rede (IOException) conta e espera. Na primeira que o
     * servidor responde, compara o nonce com o da 1ª tentativa e reenvia o MESMO pedido assinado, que o servidor deve recusar como repetição.
     * Se a rede nunca caiu, nada foi provado: erro `RedeNaoCaiu`. Só nomes e contagens no log.
     */
    private fun offlineRetry(): Pair<String, String> {
        if (!initialized) initialize()
        val st = port.state()
        if (st != "Enrolled") throw LabFailure("estado-$st")
        val cfg = config()
        var first: LabSigned? = null
        var offline = 0
        var lastError: Throwable? = null
        repeat(RETRY_MAX) { i ->
            val signed = port.signFrozen(LabRequest(cfg.signedUrl, "{\"lab\":\"rede$i\"}", cfg.operation))
            if (first == null) first = signed
            try {
                val p = port.sendFrozen(signed, null)
                if (offline == 0) throw LabFailure("RedeNaoCaiu")
                val fresh = nonceOf(first!!) != nonceOf(signed)
                val again = port.sendFrozen(signed, null)
                return "HTTP ${p.status}" to ("tentativas_sem_rede=$offline nonce_novo=${if (fresh) "sim" else "nao"} " +
                    "reenvio_do_assinado=HTTP ${again.status}${again.code?.let { " [$it]" } ?: ""} (esperado: 2xx e reenvio 409 replay)")
            } catch (e: IOException) {
                offline++; lastError = e; pause(RETRY_PAUSE_MS)
            }
        }
        throw LabFailure("RedeNaoVoltou-${lastError?.javaClass?.simpleName ?: "?"}")
    }

    /** O `nonce` do `Signature-Input` do pedido assinado; só é comparado em memória, nunca registrado. */
    private fun nonceOf(s: LabSigned): String? = s.headers.firstOrNull { it.first.equals("signature-input", true) }
        ?.let { Regex("nonce=\"([^\"]*)\"").find(it.second)?.groupValues?.get(1) }

    private fun tamper(): Pair<String, String> {
        val signed = lastSigned ?: throw LabFailure("rode-antes-POST-assinado-valido")
        val (o, d) = httpOutcome(port.sendFrozen(signed, "{\"lab\":\"ADULTERADO\"}".toByteArray()))
        return o to "$d (esperado: recusa, assinatura inválida)".trim()
    }

    private fun replay(): Pair<String, String> {
        val signed = lastSigned ?: throw LabFailure("rode-antes-POST-assinado-valido")
        val (o, d) = httpOutcome(port.sendFrozen(signed, null))
        return o to "$d (esperado: recusa por repetição)".trim()
    }

    private fun burst(): Pair<String, String> {
        val cfg = config()
        var ok = 0; var refused = 0
        repeat(BURST_SIZE) { i ->
            val p = port.post(LabRequest(cfg.signedUrl, "{\"lab\":\"burst$i\"}", cfg.operation))
            if (p.status in 200..299) ok++ else refused++
        }
        return "OK" to "$ok aceitas, $refused recusadas"
    }

    private fun wrongHost(): Pair<String, String> {
        // O SDK deve recusar (HostNotAllowed) antes de assinar: a exceção vira "ERRO HostNotAllowed", o resultado esperado.
        port.post(LabRequest(OTHER_HOST_URL, "{}", config().operation))
        return "ERRO" to "assinou (inesperado: o SDK devia recusar)"
    }

    /**
     * Ensaio do teto de avisos: UMA avaliação assinada da operação `teto_ensaio` por instalação (decisão esperada: challenge;
     * não é preciso cumprir o desafio). Só HML (via [initialize]); a segunda chamada na mesma instalação é recusada aqui.
     * O log traz só o status HTTP e o código curto do servidor, nunca o corpo.
     */
    private fun capRehearsal() {
        if (capRehearsalDone) { log.line("Ensaio do teto", "ERRO", "ja-avaliada-nesta-instalacao"); return }
        if (!ensureReady()) { log.line("Ensaio do teto", "ERRO", "ambiente nao esta pronto"); return }
        capRehearsalDone = true // marca antes de enviar: uma tentativa conta, mesmo que a rede falhe depois do envio
        step("Ensaio do teto") {
            val cfg = config()
            val p = port.post(LabRequest("${cfg.labBase}/$CAP_ROUTE", "{\"lab\":\"$CAP_OPERATION\"}", CAP_OPERATION))
            val (o, d) = httpOutcome(p)
            o to "$d operacao=$CAP_OPERATION (esperado: challenge)".trim()
        }
    }

    /**
     * D-19: sem rede e sem configuração (não passa por [initialize]). Uma linha por resultado, com a linha da matriz no rótulo:
     * `D-19 <linha> OK <n>x <sinal> <estado> {chaves}` e o custo em ms. A sonda é a mesma em todas as linhas; o botão só rotula.
     */
    private fun d19(action: LabAction) {
        val name = "D-19 " + (action.d19Line ?: "")
        try { for (line in port.d19Probe(D19_RUNS)) log.line(name, "OK", line) }
        catch (e: Throwable) { log.line(name, "ERRO " + codeOf(e)) }
    }

    /** Uma linha por resultado (`Aparelho OK fabricante=... modelo=... api=...`, `Atestação TEE OK ...`); sem rede e sem configuração. */
    private fun deviceInfo() {
        try { for (line in port.deviceInfo()) log.line("Aparelho", "OK", line) }
        catch (e: Throwable) { log.line("Aparelho", "ERRO " + codeOf(e)) }
    }

    // ---- roteiro completo -----------------------------------------------------------------------------------------

    private fun runAll() {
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

    // ---- eventos das políticas (E01..E15) -------------------------------------------------------------------------

    private fun event(id: String, what: String, expected: String, run: () -> String) {
        val got = try { run() } catch (e: Throwable) { "ERRO " + codeOf(e) }
        log.line(id, got, "$what (esperado: $expected)")
    }

    private fun http(p: LabPost) = "HTTP ${p.status}" + (p.code?.let { " [$it]" } ?: "")

    fun runPolicyEvents() {
        log.line("EVENTOS DAS POLÍTICAS", "OK", "confira cada um no Console de HML")
        if (!ensureReady()) { log.line("EVENTOS DAS POLÍTICAS", "ERRO", "parou: ambiente não está pronto (inicializar/enroll)"); return }
        val cfg = config()
        fun url(route: String) = "${cfg.labBase}/$route"
        fun body(op: String) = "{\"lab\":\"$op\"}"
        fun signed(route: String, op: String, signals: Boolean = false, wrong: List<String>? = null, opId: String? = null) =
            LabRequest(url(route), body(op), op, signals, wrong, opId)

        event("E01", "sem prova em operação ZeroTrust", "401 proof-required") { http(port.postUnsigned(url("basica"), body("lab_basica"))) }
        event("E02", "telemetria sem prova (Observe)", "200, registrada como desprotegida") { http(port.postUnsigned(url("observar"), body("lab_observar"))) }
        event("E03", "assinada válida, sem sinais", "200 (allow)") { http(port.post(signed("basica", "lab_basica"))) }
        event("E04", "assinada com sinais RASP", "200 em aparelho saudável") { http(port.post(signed("basica", "lab_basica", signals = true))) }
        event("E05", "assinatura do app trocada nos sinais (repack)", "403 APP_SIGNING_DIGEST_MISMATCH") {
            http(port.post(signed("basica", "lab_basica", signals = true, wrong = listOf(WRONG_DIGEST))))
        }
        event("E06", "operação sensível com sinais", "200 com hardware; 403 HARDWARE_ATTESTATION_REQUIRED sem") {
            http(port.post(signed("sensivel", "lab_sensivel", signals = true)))
        }
        event("E07", "alto valor (transferir) com sinais", "200 ou challenge conforme a política") {
            http(port.post(signed("transferir", "lab_transferir", signals = true)))
        }
        val opId = "lab-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12)
        event("E08a", "repetível, 1ª admissão", "200 primeiraAdmissao=true") { http(port.post(signed("repetivel", "lab_repetivel", opId = opId))) }
        event("E08b", "repetível, mesma operação (replay legítimo)", "200 primeiraAdmissao=false") { http(port.post(signed("repetivel", "lab_repetivel", opId = opId))) }
        event("E09", "corpo adulterado depois de assinar", "401 assinatura inválida") {
            val s = port.signFrozen(signed("basica", "lab_basica"))
            http(port.sendFrozen(s, body("ADULTERADO").toByteArray()))
        }
        event("E10", "mesma requisição reenviada (replay)", "409 replay") {
            val s = port.signFrozen(signed("basica", "lab_basica"))
            val first = port.sendFrozen(s, null); val second = port.sendFrozen(s, null)
            "1ª HTTP ${first.status}, reenvio " + http(second)
        }
        event("E11", "rajada de 20 assinadas", "aceitas; o limite do servidor pode recusar") {
            var ok = 0; var no = 0
            repeat(BURST_SIZE) { if (port.post(signed("basica", "lab_basica")).status in 200..299) ok++ else no++ }
            "OK $ok aceitas, $no recusadas"
        }
        event("E12", "assinar para host fora da lista", "HostNotAllowed (o SDK recusa)") {
            port.post(LabRequest(OTHER_HOST_URL, "{}", "lab_basica")); "assinou (inesperado)"
        }
        event("E13", "rotação de chave", "OK, chave nova") { port.rotate(port.fetchChallenge()); "OK" }
        event("E14", "reset + novo enroll (rotatividade de instalação) x3", "3 instalações novas") {
            repeat(3) { port.reset(); port.enroll(port.fetchChallenge()) }; "OK 3 enrolls"
        }
        event("E15", "reatestação", "OK ou recusa 'not now' do servidor") { "OK " + port.reattest() }
        log.line("FIM DOS EVENTOS", "OK", "os que dependem do aparelho (root, depurador, emulador, hook) estão no roteiro")
    }

    // ---- fumaça D22 -----------------------------------------------------------------------------------------------

    private fun smoke() {
        fun one(method: String, call: () -> Unit) {
            try { call(); log.smoke("SMOKE android $method OK") }
            catch (e: Throwable) { log.smoke("SMOKE android $method FAIL " + codeOf(e)) }
        }
        one("initialize") { initialize() }
        one("state") { port.state() }
        one("collectSignals") { port.collectSignals() }
        one("collectSignalsSnapshot") { port.snapshot(false, null) }
        one("sessionId") { port.hasSessionId() }
        log.smoke("SMOKE android DONE")
        log.line("Fumaça D22", "OK", "concluída (ver a tag ${LabLog.SMOKE_TAG} no logcat)")
    }
}
