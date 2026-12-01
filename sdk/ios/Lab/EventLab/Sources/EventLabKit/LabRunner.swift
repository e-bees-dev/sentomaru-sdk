import Foundation
import Sentomaru

public struct LabRequest: Sendable {
    public let url: String, body: String, operation: String
    public let includeSignals: Bool, operationId: String?
    public init(url: String, body: String, operation: String, includeSignals: Bool = false, operationId: String? = nil) {
        self.url = url; self.body = body; self.operation = operation; self.includeSignals = includeSignals; self.operationId = operationId
    }
}

/// Requisição já assinada (cabeçalhos e corpo congelados). Nenhum valor sai em `description`.
public struct LabSigned: Sendable, CustomStringConvertible {
    public let url: String, body: Data, headers: [(name: String, value: String)]
    public init(url: String, body: Data, headers: [(name: String, value: String)]) { self.url = url; self.body = body; self.headers = headers }
    public var description: String { "LabSigned(valores omitidos)" }
    public var headerNames: [String] { headers.map { $0.name } }
}

public struct LabPost: Sendable {
    public let status: Int, code: String?
    public init(status: Int, code: String?) { self.status = status; self.code = code }
}

/// Tudo que toca o SDK ou a rede. A implementação real (`LabSdk`) fica no app; o teste usa um duplo.
public protocol LabPort: Sendable {
    func initialize(_ config: LabConfig) async throws
    func state() async throws -> String
    func fetchChallenge() async throws -> LabChallenge
    func enroll(_ challenge: LabChallenge) async throws -> [String]
    func rotate(_ challenge: LabChallenge) async throws -> [String]
    func renewSession() async throws
    /// R14: `renewalGate()` + `needsRenewal()` do SDK, só booleanos e o código da última falha (conjunto fixo).
    func renewalGate() async throws -> String
    /// R14: `renewIfDue` do SDK; "nil" quando nada era devido (nenhuma chamada de rede) ou "renovou".
    func renewIfDue() async throws -> String
    func reset() async throws
    func collectSignals() async throws -> Int
    /// D-19: N coletas de `root_indicated` e `native_instrumentation` do SDK; devolve linhas de códigos fixos (estado, chaves de `detail`, contagem, ms),
    /// mais `systemhook_image=true|false` (só se uma imagem carregada tem esse marcador no nome; nenhum nome é devolvido).
    func d19Probe(runs: Int) async throws -> [String]
    func snapshot(rasp: Bool) async throws -> [String]
    func hasSessionId() async throws -> Bool
    /// Envia pelo `SentomaruURLSession` (assina, renova a sessão; com `includeSignals` o snapshot RASP vai em `x-sentomaru-signals`).
    func post(_ request: LabRequest) async throws -> LabPost
    func signFrozen(_ request: LabRequest) async throws -> LabSigned
    func sendFrozen(_ signed: LabSigned, bodyOverride: Data?) async throws -> LabPost
    func postUnsigned(url: String, body: String) async throws -> LabPost
}

public enum LabGroup: Sendable, CaseIterable {
    case lifecycle, signals, signed
    public var title: String {
        switch self {
        case .lifecycle: return "Ciclo de vida"
        case .signals: return "Sinais do aparelho (jailbreak, depurador, simulador, hook)"
        case .signed: return "Requisições assinadas (o servidor decide)"
        }
    }
}

/// Um botão por ação. A ordem é a da tela (duas colunas por grupo).
public enum LabAction: CaseIterable, Sendable {
    case initialize, state, enroll, rotate, renew, gate, renewIfDue, reattestDue, reset, runAll, runPolicy, smoke
    case collectSignals, snapshotRasp, snapshotWrongSigner
    /// Uma ação por linha da matriz D-19 (roteiro do dono): a sonda é a mesma; o botão só rotula o log com a linha em medição.
    case d19IosClean, d19IosFridaServer, d19IosFridaGadget, d19IosFridaRenamed, d19IosHookLib, d19IosDyldInsert, d19IosDebugger, d19IosJbHidden
    case signedOk, tamper, replay, burst, wrongHost, tetoEnsaio

    public var label: String {
        switch self {
        case .initialize: return "Inicializar"
        case .state: return "Estado / motivo de re-inscrição"
        case .enroll: return "Enroll (desafio)"
        case .rotate: return "Rotacionar chave"
        case .renew: return "Renovar sessão"
        case .gate: return "Portão de renovação (estado)"
        case .renewIfDue: return "Renovar se devida (renewIfDue)"
        case .reattestDue: return "Reatestação devida?"
        case .reset: return "Resetar (apaga o estado)"
        case .runAll: return "Executar roteiro completo"
        case .runPolicy: return "Executar TODOS os eventos das políticas"
        case .smoke: return "Executar fumaça D22"
        case .collectSignals: return "Coletar sinais"
        case .snapshotRasp: return "Snapshot com RASP"
        case .snapshotWrongSigner: return "Snapshot: assinatura do app trocada (simula repack)"
        case .d19IosClean: return "D-19 ios-clean: linha-base (N=20, sem rede)"
        case .d19IosFridaServer: return "D-19 ios-frida-server (N=20)"
        case .d19IosFridaGadget: return "D-19 ios-frida-gadget (N=20)"
        case .d19IosFridaRenamed: return "D-19 ios-frida-renamed (N=20)"
        case .d19IosHookLib: return "D-19 ios-hook-lib (N=20)"
        case .d19IosDyldInsert: return "D-19 ios-dyld-insert (N=20)"
        case .d19IosDebugger: return "D-19 ios-debugger (N=20)"
        case .d19IosJbHidden: return "D-19 ios-jb-hidden (N=20)"
        case .signedOk: return "POST assinado válido"
        case .tamper: return "Corpo adulterado depois de assinar"
        case .replay: return "Repetir a mesma requisição (replay)"
        case .burst: return "Rajada de 20 assinadas"
        case .wrongHost: return "Assinar para outro host (fora da lista)"
        case .tetoEnsaio: return "Ensaio do teto: avaliar teto_ensaio (1x)"
        }
    }

    /// Identificador da linha da matriz D-19 que o botão mede (neutro de plataforma: o laboratório Android reusa o mesmo formato); nil nas outras ações.
    public var d19Line: String? {
        switch self {
        case .d19IosClean: return "ios-clean"
        case .d19IosFridaServer: return "ios-frida-server"
        case .d19IosFridaGadget: return "ios-frida-gadget"
        case .d19IosFridaRenamed: return "ios-frida-renamed"
        case .d19IosHookLib: return "ios-hook-lib"
        case .d19IosDyldInsert: return "ios-dyld-insert"
        case .d19IosDebugger: return "ios-debugger"
        case .d19IosJbHidden: return "ios-jb-hidden"
        default: return nil
        }
    }

    public var group: LabGroup {
        switch self {
        case .initialize, .state, .enroll, .rotate, .renew, .gate, .renewIfDue, .reattestDue, .reset, .runAll, .runPolicy, .smoke: return .lifecycle
        case .collectSignals, .snapshotRasp, .snapshotWrongSigner, .d19IosClean, .d19IosFridaServer, .d19IosFridaGadget, .d19IosFridaRenamed, .d19IosHookLib, .d19IosDyldInsert, .d19IosDebugger, .d19IosJbHidden: return .signals
        case .signedOk, .tamper, .replay, .burst, .wrongHost, .tetoEnsaio: return .signed
        }
    }
}

/// A lógica dos botões, sem UIKit: cada `LabAction` vira chamadas à `LabPort` e UMA linha de log com nomes e resultados.
/// Nunca registra valor de sinal, sessionId, chave, assinatura, desafio ou token.
public actor LabRunner {
    public static let burstSize = 20
    public static let d19Runs = 20
    public static let otherHostUrl = "https://example.com/lab"
    /// Operação do ensaio do teto de avisos (migração 0242, só HML) e a rota do backend do lab que a declara.
    public static let capOperation = "teto_ensaio"
    public static let capRoute = "teto-ensaio"

    private let port: LabPort
    private let log: LabLog
    private let config: @Sendable () throws -> LabConfig
    private var initialized = false
    private var lastSigned: LabSigned?
    private var capRehearsalDone = false

    public init(port: LabPort, log: LabLog, config: @escaping @Sendable () throws -> LabConfig) {
        self.port = port; self.log = log; self.config = config
    }

    public func execute(_ action: LabAction) async {
        switch action {
        case .initialize: await step("Inicializar") { try await self.initialize(); return ("OK", "") }
        case .state: await step("Estado") { ("OK", try await self.port.state()) }
        case .enroll: await step("Enroll") { ("OK", "campos: " + (try await self.port.enroll(try await self.port.fetchChallenge())).joined(separator: ",")) }
        case .rotate: await step("Rotacionar chave") { ("OK", "campos: " + (try await self.port.rotate(try await self.port.fetchChallenge())).joined(separator: ",")) }
        case .renew: await step("Renovar sessão") { try await self.port.renewSession(); return ("OK", "") }
        case .gate: await step("Portão") { ("OK", try await self.port.renewalGate()) }
        case .renewIfDue: await step("renewIfDue") { ("OK", try await self.port.renewIfDue()) }
        case .reattestDue: await step("Reatestação devida") { ("N/A", "Unimplemented no iOS: sem reatestação no SDK") }
        case .reset: await step("Resetar") { try await self.port.reset(); await self.clearCapRehearsal(); return ("OK", "o próximo enroll cria identidade nova") }
        case .runAll: await runAll()
        case .runPolicy: await runPolicyEvents()
        case .smoke: await smoke()
        case .collectSignals: await step("Coletar sinais") { ("OK", "\(try await self.port.collectSignals()) sinal(is)") }
        case .d19IosClean, .d19IosFridaServer, .d19IosFridaGadget, .d19IosFridaRenamed, .d19IosHookLib, .d19IosDyldInsert, .d19IosDebugger, .d19IosJbHidden:
            // Não usa `step`: escreve uma linha por resultado, com a linha da matriz no rótulo. Só códigos fixos do SDK; sem rede nem configuração.
            let name = "D-19 " + (action.d19Line ?? "")
            do { for line in try await self.port.d19Probe(runs: Self.d19Runs) { log.line(name, "OK", line) } }
            catch { log.line(name, "ERRO " + code(of: error)) }
        case .snapshotRasp: await step("Snapshot RASP") { ("OK", "campos: " + (try await self.port.snapshot(rasp: true)).joined(separator: ",")) }
        case .snapshotWrongSigner:
            // iOS não tem digest de assinatura esperado configurável (sinal só do Android): o botão registra que não se aplica.
            await step("Snapshot assinatura trocada") { ("N/A", "sem digest de assinatura esperado no iOS; os sinais RASP/app integrity são UNSUPPORTED aqui") }
        case .signedOk: await step("POST assinado válido") { try await self.signedOk() }
        case .tamper: await step("Corpo adulterado") { try await self.tamper() }
        case .replay: await step("Repetir requisição") { try await self.replay() }
        case .burst: await step("Rajada de 20") { try await self.burst() }
        case .wrongHost: await step("Assinar para outro host") { try await self.wrongHost() }
        case .tetoEnsaio: await capRehearsal()
        }
    }

    // MARK: infraestrutura

    private func initialize() async throws {
        let cfg = try config()
        try cfg.requireHml() // só HML: recusa antes de criar o SDK
        try await port.initialize(cfg)
        initialized = true
    }

    /// Roda `body`; devolve se deu certo e escreve a linha. Falha vira `ERRO <código>`.
    @discardableResult
    private func step(_ name: String, _ body: () async throws -> (String, String)) async -> Bool {
        do {
            let (outcome, detail) = try await body()
            log.line(name, outcome, detail)
            return outcome.hasPrefix("OK") || outcome.hasPrefix("HTTP") || outcome == "N/A"
        } catch {
            log.line(name, "ERRO " + code(of: error)); return false
        }
    }

    private func code(of error: Error) -> String {
        if let e = error as? LabFailure { return e.code }
        if let e = error as? SentomaruError { return e.code }
        if error is URLError { return "URLError" }
        return String(describing: type(of: error))
    }

    private func ensureReady() async -> Bool {
        if !initialized {
            let ok = await step("Inicializar") { try await self.initialize(); return ("OK", "(automático)") }
            if !ok { return false }
        }
        let st: String
        do { st = try await port.state() } catch { log.line("Estado", "ERRO " + code(of: error)); return false }
        if st == "Enrolled" { return true }
        return await step("Enroll") { ("OK", "(automático) campos: " + (try await self.port.enroll(try await self.port.fetchChallenge())).joined(separator: ",")) }
    }

    // MARK: requisições assinadas

    private func httpOutcome(_ p: LabPost) -> (String, String) { ("HTTP \(p.status)", p.code.map { "[\($0)]" } ?? "") }

    private func signedOk() async throws -> (String, String) {
        let cfg = try config()
        let signed = try await port.signFrozen(LabRequest(url: cfg.signedUrl, body: "{\"lab\":\"ok\"}", operation: cfg.operation))
        lastSigned = signed
        let (o, d) = httpOutcome(try await port.sendFrozen(signed, bodyOverride: nil))
        return (o, "\(d) cabeçalhos: \(signed.headerNames.joined(separator: ",")) (esperado: HTTP 2xx)".trimmingCharacters(in: .whitespaces))
    }

    private func tamper() async throws -> (String, String) {
        guard let signed = lastSigned else { throw LabFailure("rode-antes-POST-valido") }
        let (o, d) = httpOutcome(try await port.sendFrozen(signed, bodyOverride: Data("{\"lab\":\"ADULTERADO\"}".utf8)))
        return (o, "\(d) (esperado: recusa, assinatura inválida)".trimmingCharacters(in: .whitespaces))
    }

    private func replay() async throws -> (String, String) {
        guard let signed = lastSigned else { throw LabFailure("rode-antes-POST-valido") }
        let (o, d) = httpOutcome(try await port.sendFrozen(signed, bodyOverride: nil))
        return (o, "\(d) (esperado: recusa por repetição)".trimmingCharacters(in: .whitespaces))
    }

    private func burst() async throws -> (String, String) {
        let cfg = try config()
        var ok = 0, refused = 0
        for i in 0..<LabRunner.burstSize {
            let p = try await port.post(LabRequest(url: cfg.signedUrl, body: "{\"lab\":\"burst\(i)\"}", operation: cfg.operation))
            if (200...299).contains(p.status) { ok += 1 } else { refused += 1 }
        }
        return ("OK", "\(ok) aceitas, \(refused) recusadas")
    }

    private func wrongHost() async throws -> (String, String) {
        // O SDK deve recusar (HostNotAllowed) antes de assinar: a exceção vira "ERRO HostNotAllowed", o resultado esperado.
        _ = try await port.post(LabRequest(url: LabRunner.otherHostUrl, body: "{}", operation: try config().operation))
        return ("ERRO", "assinou (inesperado: o SDK devia recusar)")
    }

    private func clearCapRehearsal() { capRehearsalDone = false }

    /// Ensaio do teto de avisos: UMA avaliação assinada de `teto_ensaio` por instalação (decisão esperada: challenge; não é preciso
    /// cumprir o desafio). Só HML (via `initialize`); a segunda chamada na mesma instalação é recusada aqui. O log traz só o status
    /// HTTP e o código curto do servidor, nunca o corpo.
    private func capRehearsal() async {
        if capRehearsalDone { log.line("Ensaio do teto", "ERRO", "ja-avaliada-nesta-instalacao"); return }
        guard await ensureReady() else { log.line("Ensaio do teto", "ERRO", "ambiente nao esta pronto"); return }
        capRehearsalDone = true // marca antes de enviar: uma tentativa conta, mesmo que a rede falhe depois do envio
        await step("Ensaio do teto") {
            let cfg = try self.config()
            let p = try await self.port.post(LabRequest(url: cfg.labBase + "/" + LabRunner.capRoute, body: "{\"lab\":\"\(LabRunner.capOperation)\"}", operation: LabRunner.capOperation))
            let (o, d) = self.httpOutcome(p)
            return (o, "\(d) operacao=\(LabRunner.capOperation) (esperado: challenge)".trimmingCharacters(in: .whitespaces))
        }
    }

    // MARK: roteiro completo

    private func runAll() async {
        let ok = await step("Inicializar") { try await self.initialize(); return ("OK", "") }
        if !ok { log.line("ROTEIRO", "ERRO", "parou na inicialização"); return }
        let order: [LabAction] = [.state, .enroll, .state, .collectSignals, .snapshotRasp, .snapshotWrongSigner, .renew, .reattestDue,
                                  .signedOk, .tamper, .replay, .burst, .wrongHost, .rotate]
        let mark = log.mark()
        for a in order { await execute(a) }
        let (outcome, detail) = LabLog.summary(log.since(mark))
        log.line("ROTEIRO COMPLETO", outcome, detail)
    }

    // MARK: eventos das políticas (E01..E15)

    private func event(_ id: String, _ what: String, _ expected: String, _ run: () async throws -> String) async {
        let got: String
        do { got = try await run() } catch { got = "ERRO " + code(of: error) }
        log.line(id, got, "\(what) (esperado: \(expected))")
    }

    private func http(_ p: LabPost) -> String { "HTTP \(p.status)" + (p.code.map { " [\($0)]" } ?? "") }

    public func runPolicyEvents() async {
        log.line("EVENTOS DAS POLÍTICAS", "OK", "confira cada um no Console de HML")
        guard await ensureReady() else {
            log.line("EVENTOS DAS POLÍTICAS", "ERRO", "parou: ambiente não está pronto (inicializar/enroll)"); return
        }
        let cfg: LabConfig
        do { cfg = try config() } catch { log.line("EVENTOS DAS POLÍTICAS", "ERRO", code(of: error)); return }
        func url(_ route: String) -> String { "\(cfg.labBase)/\(route)" }
        func body(_ op: String) -> String { "{\"lab\":\"\(op)\"}" }
        func signed(_ route: String, _ op: String, signals: Bool = false, opId: String? = nil) -> LabRequest {
            LabRequest(url: url(route), body: body(op), operation: op, includeSignals: signals, operationId: opId)
        }

        await event("E01", "sem prova em operação ZeroTrust", "401 proof-required") { self.http(try await self.port.postUnsigned(url: url("basica"), body: body("lab_basica"))) }
        await event("E02", "telemetria sem prova (Observe)", "200, registrada como desprotegida") { self.http(try await self.port.postUnsigned(url: url("observar"), body: body("lab_observar"))) }
        await event("E03", "assinada válida, sem sinais", "200 (allow)") { self.http(try await self.port.post(signed("basica", "lab_basica"))) }
        await event("E04", "assinada com sinais", "200 em aparelho saudável") { self.http(try await self.port.post(signed("basica", "lab_basica", signals: true))) }
        // iOS não tem como trocar o digest da assinatura do app nos sinais (sinal só do Android): registra que não se aplica.
        log.line("E05", "N/A", "assinatura do app trocada nos sinais (repack) (esperado: só no Android; no iOS o sinal app_signing_digest não é configurável)")
        await event("E06", "operação sensível com sinais", "200 com App Attest verificado; 403 HARDWARE_ATTESTATION_REQUIRED sem") { self.http(try await self.port.post(signed("sensivel", "lab_sensivel", signals: true))) }
        await event("E07", "alto valor (transferir) com sinais", "200 ou challenge conforme a política") { self.http(try await self.port.post(signed("transferir", "lab_transferir", signals: true))) }
        let opId = "lab-" + String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12))
        await event("E08a", "repetível, 1ª admissão", "200 primeiraAdmissao=true") { self.http(try await self.port.post(signed("repetivel", "lab_repetivel", opId: opId))) }
        await event("E08b", "repetível, mesma operação (replay legítimo)", "200 primeiraAdmissao=false") { self.http(try await self.port.post(signed("repetivel", "lab_repetivel", opId: opId))) }
        await event("E09", "corpo adulterado depois de assinar", "401 assinatura inválida") {
            let s = try await self.port.signFrozen(signed("basica", "lab_basica"))
            return self.http(try await self.port.sendFrozen(s, bodyOverride: Data(body("ADULTERADO").utf8)))
        }
        await event("E10", "mesma requisição reenviada (replay)", "409 replay") {
            let s = try await self.port.signFrozen(signed("basica", "lab_basica"))
            let first = try await self.port.sendFrozen(s, bodyOverride: nil)
            let second = try await self.port.sendFrozen(s, bodyOverride: nil)
            return "1ª HTTP \(first.status), reenvio " + self.http(second)
        }
        await event("E11", "rajada de 20 assinadas", "aceitas; o limite do servidor pode recusar") {
            var ok = 0, no = 0
            for _ in 0..<LabRunner.burstSize { if (200...299).contains(try await self.port.post(signed("basica", "lab_basica")).status) { ok += 1 } else { no += 1 } }
            return "OK \(ok) aceitas, \(no) recusadas"
        }
        await event("E12", "assinar para host fora da lista", "HostNotAllowed (o SDK recusa)") {
            _ = try await self.port.post(LabRequest(url: LabRunner.otherHostUrl, body: "{}", operation: "lab_basica")); return "assinou (inesperado)"
        }
        await event("E13", "rotação de chave", "OK, chave nova") { _ = try await self.port.rotate(try await self.port.fetchChallenge()); return "OK" }
        await event("E14", "reset + novo enroll (rotatividade de instalação) x3", "3 instalações novas") {
            for _ in 0..<3 { try await self.port.reset(); _ = try await self.port.enroll(try await self.port.fetchChallenge()) }
            return "OK 3 enrolls"
        }
        await event("E15", "reatestação", "Unimplemented no iOS") { throw LabFailure("Unimplemented") }
        log.line("FIM DOS EVENTOS", "OK", "os que dependem do aparelho (jailbreak, depurador, simulador, hook) estão no roteiro")
    }

    // MARK: fumaça D22

    private func smoke() async {
        func one(_ method: String, _ call: () async throws -> Void) async {
            do { try await call(); log.smoke("SMOKE ios \(method) OK") } catch { log.smoke("SMOKE ios \(method) FAIL " + code(of: error)) }
        }
        await one("initialize") { try await self.initialize() }
        await one("state") { _ = try await self.port.state() }
        await one("collectSignals") { _ = try await self.port.collectSignals() }
        await one("collectSignalsSnapshot") { _ = try await self.port.snapshot(rasp: false) }
        await one("sessionId") { _ = try await self.port.hasSessionId() }
        log.smoke("SMOKE ios DONE")
        log.line("Fumaça D22", "OK", "concluída (ver o prefixo \(LabLog.smokeTag) no console)")
    }
}
