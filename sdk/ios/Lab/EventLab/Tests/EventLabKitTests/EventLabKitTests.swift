import XCTest
@testable import EventLabKit
import Sentomaru

/// Duplo da `LabPort`: registra cada chamada pelo nome, sem SDK nem rede.
private final class FakePort: LabPort, @unchecked Sendable {
    private let lock = NSLock()
    private var _calls: [String] = []
    var calls: [String] { lock.lock(); defer { lock.unlock() }; return _calls }
    var state = "NotEnrolled"
    var failOn: String?
    var postResult = LabPost(status: 200, code: nil)
    private func rec(_ name: String) throws {
        lock.lock(); _calls.append(name); lock.unlock()
        if failOn == name { throw SentomaruError.hostNotAllowed }
    }
    func initialize(_ config: LabConfig) async throws { try rec("initialize") }
    func state() async throws -> String { try rec("state"); return state }
    func fetchChallenge() async throws -> LabChallenge { try rec("fetchChallenge"); return LabChallenge(id: "id", token: "tok", attestationChallengeB64: "AAAA", expiresAtEpochMs: 1) }
    func enroll(_ challenge: LabChallenge) async throws -> [String] { try rec("enroll"); state = "Enrolled"; return ["installationId"] }
    func rotate(_ challenge: LabChallenge) async throws -> [String] { try rec("rotate"); return ["keyId"] }
    func renewSession() async throws { try rec("renewSession") }
    func renewalGate() async throws -> String { try rec("renewalGate"); return "g" }
    func renewIfDue() async throws -> String { try rec("renewIfDue"); return "nil" }
    func reset() async throws { try rec("reset"); state = "NotEnrolled" }
    func collectSignals() async throws -> Int { try rec("collectSignals"); return 6 }
    func d19Probe(runs: Int) async throws -> [String] { try rec("d19Probe runs=\(runs)"); return ["20x root_indicated DETECTED {jb_path=true}", "systemhook_image=true images=3"] }
    func snapshot(rasp: Bool) async throws -> [String] { try rec("snapshot rasp=\(rasp)"); return ["catalogVersion"] }
    func hasSessionId() async throws -> Bool { try rec("sessionId"); return true }
    func post(_ request: LabRequest) async throws -> LabPost {
        try rec("post \(request.url.split(separator: "/").last!) signals=\(request.includeSignals)")
        if request.url == LabRunner.otherHostUrl { throw SentomaruError.hostNotAllowed } // o SDK real recusa antes de assinar
        return postResult
    }
    func signFrozen(_ request: LabRequest) async throws -> LabSigned { try rec("signFrozen"); return LabSigned(url: request.url, body: Data(request.body.utf8), headers: [("Signature", "x")]) }
    func sendFrozen(_ signed: LabSigned, bodyOverride: Data?) async throws -> LabPost { try rec("sendFrozen override=\(bodyOverride != nil)"); return LabPost(status: 200, code: nil) }
    func postUnsigned(url: String, body: String) async throws -> LabPost { try rec("postUnsigned \(url.split(separator: "/").last!)"); return LabPost(status: 401, code: "proof-required") }
}

private final class Sink: @unchecked Sendable {
    private let lock = NSLock()
    private var _lines: [String] = [], _smoke: [String] = [], _file: [String] = []
    var lines: [String] { lock.lock(); defer { lock.unlock() }; return _lines }
    var smoke: [String] { lock.lock(); defer { lock.unlock() }; return _smoke }
    var file: [String] { lock.lock(); defer { lock.unlock() }; return _file }
    lazy var log = LabLog(console: { [self] in lock.lock(); _lines.append($0); lock.unlock() },
                          persist: { [self] in lock.lock(); _file.append($0); lock.unlock() },
                          smokeSink: { [self] in lock.lock(); _smoke.append($0); lock.unlock() })
}

private func json(_ env: String = "hml", enrollment: String = "https://exemplos-hml.sentomaru.com.br/ios/integrity/v1/poc-eval/lab-ios/hml/installations") -> String {
    """
    {"organization":"poc-eval","app":"lab-ios","environment":"\(env)","enrollmentUrl":"\(enrollment)",
     "allowedHost":"exemplos-hml.sentomaru.com.br","challengeUrl":"https://exemplos-hml.sentomaru.com.br/ios/integrity/challenges",
     "labBase":"https://exemplos-hml.sentomaru.com.br/ios/lab"}
    """
}
private func config(_ env: String = "hml") -> LabConfig { try! LabConfig.parse(json(env)) }

final class LabResumoRoteiroTests: XCTestCase {
    func testResumoSoDizOkSemPassoEmErroEListaOsPassos() async throws {
        let bom = Sink()
        await LabRunner(port: FakePort(), log: bom.log) { config() }.execute(.runAll)
        XCTAssertTrue(bom.lines.last!.hasPrefix("ROTEIRO COMPLETO OK"), bom.lines.last!)
        XCTAssertNotNil(bom.lines.last!.range(of: #"N/A=\d+"#, options: .regularExpression), bom.lines.last!)
        let port = FakePort(); port.failOn = "renewSession"
        let ruim = Sink()
        await LabRunner(port: port, log: ruim.log) { config() }.execute(.runAll)
        let last = ruim.lines.last!
        XCTAssertTrue(last.hasPrefix("ROTEIRO COMPLETO ERRO"), last)
        XCTAssertTrue(last.contains("Renovar sessão"), last)
        XCTAssertNotNil(last.range(of: #"N/A=\d+"#, options: .regularExpression), last)
    }
}

final class LabRunnerTests: XCTestCase {
    func testCadaBotaoChamaOQueAEspecificacaoManda() async throws {
        let expected: [LabAction: [String]] = [
            .initialize: ["initialize"],
            .state: ["state"],
            .enroll: ["fetchChallenge", "enroll"],
            .rotate: ["fetchChallenge", "rotate"],
            .renew: ["renewSession"], .gate: ["renewalGate"], .renewIfDue: ["renewIfDue"],
            .reset: ["reset"],
            .collectSignals: ["collectSignals"],
            .snapshotRasp: ["snapshot rasp=true"],
            .d19IosClean: ["d19Probe runs=20"], .d19IosFridaServer: ["d19Probe runs=20"], .d19IosFridaGadget: ["d19Probe runs=20"], .d19IosFridaRenamed: ["d19Probe runs=20"],
            .d19IosHookLib: ["d19Probe runs=20"], .d19IosDyldInsert: ["d19Probe runs=20"], .d19IosDebugger: ["d19Probe runs=20"], .d19IosJbHidden: ["d19Probe runs=20"],
            .signedOk: ["signFrozen", "sendFrozen override=false"],
            .burst: Array(repeating: "post basica signals=false", count: 20),
            .wrongHost: ["post lab signals=false"],
            .tetoEnsaio: ["initialize", "state", "fetchChallenge", "enroll", "post teto-ensaio signals=false"],
            // iOS não tem reatestação nem digest de assinatura esperado: não chamam o SDK.
            .reattestDue: [], .snapshotWrongSigner: [],
        ]
        for (action, calls) in expected {
            let port = FakePort(), sink = Sink()
            await LabRunner(port: port, log: sink.log) { config() }.execute(action)
            XCTAssertEqual(port.calls, calls, "\(action)")
        }
        let composite: Set<LabAction> = [.runAll, .runPolicy, .smoke, .tamper, .replay]
        XCTAssertEqual(Set(LabAction.allCases), Set(expected.keys).union(composite))
    }

    func testEnsaioDoTetoAvaliaUmaVezComAOperacaoCerta() async {
        let port = FakePort(), sink = Sink()
        port.postResult = LabPost(status: 401, code: "step-up-required")
        let r = LabRunner(port: port, log: sink.log) { config() }
        await r.execute(.tetoEnsaio); await r.execute(.tetoEnsaio)
        XCTAssertEqual(port.calls.filter { $0.hasPrefix("post") }, ["post teto-ensaio signals=false"])
        XCTAssertTrue(sink.lines.contains { $0.hasPrefix("Ensaio do teto HTTP 401 [step-up-required] operacao=teto_ensaio") }, "\(sink.lines)")
        XCTAssertTrue(sink.lines.last!.hasPrefix("Ensaio do teto ERRO ja-avaliada-nesta-instalacao"))
    }

    func testEnsaioDoTetoRecusaProdSemSdkNemRede() async {
        let port = FakePort(), sink = Sink()
        await LabRunner(port: port, log: sink.log) { config("prod") }.execute(.tetoEnsaio)
        XCTAssertTrue(port.calls.allSatisfy { $0 != "initialize" && $0 != "enroll" && !$0.hasPrefix("post") })
        XCTAssertTrue(sink.lines.contains { $0.contains("RECUSADO-ambiente-nao-hml") })
    }

    func testEnsaioDoTetoDepoisDeResetPodeAvaliarDeNovo() async {
        let port = FakePort(), sink = Sink()
        let r = LabRunner(port: port, log: sink.log) { config() }
        await r.execute(.tetoEnsaio); await r.execute(.reset); await r.execute(.tetoEnsaio)
        XCTAssertEqual(port.calls.filter { $0 == "post teto-ensaio signals=false" }.count, 2)
    }

    func testModoDeLancamentoLabteto() {
        XCTAssertEqual(LaunchMode.from(arguments: ["app", "-labteto"]), .capRehearsal)
        XCTAssertEqual(LaunchMode.from(arguments: ["app", "-labenroll"]), .enrollSigned)
        XCTAssertEqual(LabSteps.actions(from: ["app", "-labsteps", "init,renew,signed"]), [.initialize, .renew, .signedOk])
        XCTAssertEqual(LabSteps.steps(from: ["app", "-labsteps", "ifdue,wait6,gate"]), [.action(.renewIfDue), .wait(6), .action(.gate)])
        XCTAssertNil(LabSteps.steps(from: ["app", "-labsteps", "wait0"]))
        XCTAssertNil(LabSteps.actions(from: ["app", "-labsteps", "init,voar"]))
        XCTAssertNil(LabSteps.actions(from: ["app"]))
        XCTAssertEqual(LaunchMode.from(arguments: ["app", "-labpolicy", "-labteto"]), .policy)
        XCTAssertEqual(LaunchMode.from(arguments: ["app"]), .none)
    }

    func testD19RegistraUmaLinhaPorResultadoSemRedeNemConfiguracao() async {
        let port = FakePort(), sink = Sink()
        await LabRunner(port: port, log: sink.log) { throw LabFailure("sem-config") }.execute(.d19IosDyldInsert)
        XCTAssertEqual(port.calls, ["d19Probe runs=20"])
        XCTAssertEqual(sink.lines, ["D-19 ios-dyld-insert OK 20x root_indicated DETECTED {jb_path=true}", "D-19 ios-dyld-insert OK systemhook_image=true images=3"])
    }

    func testReatestacaoNoIosEUnimplemented() async {
        let port = FakePort(), sink = Sink()
        await LabRunner(port: port, log: sink.log) { config() }.execute(.reattestDue)
        XCTAssertEqual(sink.lines.last, "Reatestação devida N/A Unimplemented no iOS: sem reatestação no SDK")
    }

    func testAdulteracaoEReplayReusamAAssinaturaAntiga() async {
        let port = FakePort(), sink = Sink()
        let r = LabRunner(port: port, log: sink.log) { config() }
        await r.execute(.tamper)
        XCTAssertTrue(sink.lines.last!.contains("ERRO rode-antes-POST-valido"))
        await r.execute(.signedOk); await r.execute(.tamper); await r.execute(.replay)
        XCTAssertEqual(port.calls, ["signFrozen", "sendFrozen override=false", "sendFrozen override=true", "sendFrozen override=false"])
    }

    func testRecusaProdAntesDeCriarOSdk() async {
        for env in ["prod", "hml-2", "Hml"] {
            let port = FakePort(), sink = Sink()
            await LabRunner(port: port, log: sink.log) { config(env) }.execute(.initialize)
            XCTAssertTrue(port.calls.isEmpty, "sem chamada ao SDK para \(env)")
            XCTAssertTrue(sink.lines.last!.hasPrefix("Inicializar ERRO RECUSADO-ambiente-nao-hml"), sink.lines.last!)
        }
        let port = FakePort(), sink = Sink()
        let r = LabRunner(port: port, log: sink.log) { config("prod") }
        await r.execute(.runPolicy); await r.execute(.runAll)
        XCTAssertTrue(port.calls.allSatisfy { $0 != "initialize" && $0 != "enroll" && !$0.hasPrefix("post") })
    }

    func testUrlDeProdEConfigDeExemploSaoRecusadas() throws {
        for url in ["https://h/v1/o/a/prod/installations", "https://prod.h/x"] {
            let c = try LabConfig.parse(json(enrollment: url))
            XCTAssertThrowsError(try c.requireHml()) { XCTAssertEqual(($0 as? LabFailure)?.code, LabConfig.refusedEnvironment) }
        }
        let ex = try LabConfig.parse(json(enrollment: "https://api.hml.example/x/installations"))
        XCTAssertThrowsError(try ex.requireHml()) { XCTAssertEqual(($0 as? LabFailure)?.code, "config-de-exemplo") }
        XCTAssertNoThrow(try config().requireHml())
    }

    func testEventosInicializamEInscrevemSozinhos() async {
        let port = FakePort(), sink = Sink()
        await LabRunner(port: port, log: sink.log) { config() }.execute(.runPolicy)
        XCTAssertEqual(Array(port.calls.prefix(4)), ["initialize", "state", "fetchChallenge", "enroll"])
        let ids = sink.lines.compactMap { $0.split(separator: " ").first.map(String.init) }.filter { $0.range(of: "^E\\d\\d[ab]?$", options: .regularExpression) != nil }
        XCTAssertEqual(ids, ["E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08a", "E08b", "E09", "E10", "E11", "E12", "E13", "E14", "E15"])
        XCTAssertTrue(sink.lines.contains { $0.hasPrefix("E01 HTTP 401 [proof-required]") })
        XCTAssertTrue(sink.lines.contains { $0.hasPrefix("E05 N/A") })
        XCTAssertTrue(sink.lines.contains { $0.hasPrefix("E15 ERRO Unimplemented") })
        // Com sinais: E04, E06 e E07.
        XCTAssertEqual(port.calls.filter { $0.hasSuffix("signals=true") }.count, 3)
    }

    func testEventosParamSeOAmbienteNaoFicaPronto() async {
        let port = FakePort(), sink = Sink()
        port.failOn = "fetchChallenge"
        await LabRunner(port: port, log: sink.log) { config() }.execute(.runPolicy)
        XCTAssertTrue(sink.lines.contains { $0.hasPrefix("EVENTOS DAS POLÍTICAS ERRO") })
        XCTAssertTrue(port.calls.allSatisfy { !$0.hasPrefix("post") })
    }

    func testFumacaD22ImprimeAsLinhasDoProtocolo() async {
        let sink = Sink()
        await LabRunner(port: FakePort(), log: sink.log) { config() }.execute(.smoke)
        XCTAssertEqual(sink.smoke, ["SMOKE ios initialize OK", "SMOKE ios state OK", "SMOKE ios collectSignals OK",
                                    "SMOKE ios collectSignalsSnapshot OK", "SMOKE ios sessionId OK", "SMOKE ios DONE"])
    }

    func testErroDoSdkViraLinhaComCodigoSemMensagem() async {
        let port = FakePort(), sink = Sink()
        port.failOn = "renewSession"
        await LabRunner(port: port, log: sink.log) { config() }.execute(.renew)
        XCTAssertEqual(sink.lines.last, "Renovar sessão ERRO HostNotAllowed")
    }
}

final class LabLogTests: XCTestCase {
    func testLinhaTemOFormatoEscopadoEMantemAs40Ultimas() {
        let sink = Sink()
        let log = LabLog(console: { _ in }, persist: { _ in }, now: { "12:00:00" })
        _ = sink
        log.line("Estado", "OK", "Enrolled")
        for i in 0..<60 { log.line("B\(i)", "OK") }
        XCTAssertEqual(log.visible().count, 40)
        XCTAssertEqual(log.visible().last, "B59 OK")
    }

    func testLogNaoCarregaValorSecreto() {
        let sink = Sink()
        let sessionId = "0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77"
        let key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexampleexampleexample0123456789ab=="
        let sig = "sig1=:MEUCIQDexampleSignatureValueThatIsLong0123456789abcdef:"
        let challenge = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq8s="
        sink.log.line("Enroll", "OK", "sessionId=\(sessionId) chave=\(key) assinatura=\(sig) desafio=\(challenge) Bearer abc.def.ghi")
        sink.log.smoke("SMOKE ios sessionId OK \(sessionId)")
        let all = (sink.lines + sink.file + sink.smoke).joined(separator: "\n")
        for secret in [sessionId, key, sig, challenge, "abc.def.ghi", "MEUCIQD"] { XCTAssertFalse(all.contains(secret), secret) }
        XCTAssertTrue(all.contains("[oculto]"))
    }

    func testTiposSensiveisNaoExpoemValorNaDescricao() {
        let c = LabChallenge(id: "0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77", token: "tokentokentokentoken", attestationChallengeB64: "AAAA", expiresAtEpochMs: 1)
        XCTAssertFalse("\(c)".contains("tokentoken")); XCTAssertFalse("\(c)".contains("0b9f2c1e"))
        XCTAssertFalse("\(LabSigned(url: "u", body: Data(), headers: [("Signature", "segredo")]))".contains("segredo"))
        XCTAssertFalse("\(config())".contains("exemplos-hml"))
    }
}

final class LabCoreTests: XCTestCase {
    func testDesafioViraObjetoComOsQuatroCampos() throws {
        let body = Data(#"{"challengeId":"0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77","challenge":"abc","attestationChallenge":"AAAA","expiresAt":"2026-11-18T12:00:00Z"}"#.utf8)
        let c = try LabChallenge.fromResponse(body)
        XCTAssertEqual(c.id, "0b9f2c1e-7a34-4d5b-9c10-2f8e6a1d3b77"); XCTAssertEqual(c.token, "abc"); XCTAssertEqual(c.attestationChallengeB64, "AAAA")
        XCTAssertEqual(c.expiresAtEpochMs, 1_795_003_200_000)
        XCTAssertThrowsError(try LabChallenge.fromResponse(Data(#"{"challengeId":"x"}"#.utf8))) { XCTAssertEqual(($0 as? LabFailure)?.code, "desafio-incompleto") }
        XCTAssertThrowsError(try LabChallenge.fromResponse(Data("\"so-uma-string\"".utf8))) { XCTAssertEqual(($0 as? LabFailure)?.code, "desafio-incompleto") }
    }

    func testConfiguracaoDeriva() throws {
        let c = config()
        XCTAssertEqual(c.renewalUrl, "https://exemplos-hml.sentomaru.com.br/ios/integrity/v1/poc-eval/lab-ios/hml/sessions")
        XCTAssertEqual(c.demoUser, "lab")
        XCTAssertEqual(c.signedUrl, "https://exemplos-hml.sentomaru.com.br/ios/lab/basica")
        XCTAssertThrowsError(try LabConfig.parse("{}")) { XCTAssertTrue(($0 as! LabFailure).code.hasPrefix("config-sem-")) }
    }

    func testArgumentoDeLancamento() {
        XCTAssertEqual(LaunchMode.from(arguments: ["app"]), .none)
        XCTAssertEqual(LaunchMode.from(arguments: ["app", "-labauto"]), .auto)
        XCTAssertEqual(LaunchMode.from(arguments: ["app", "-labauto", "-labpolicy"]), .policy)
    }

    func testRecusaDoServidorSoAceitaTokenCurto() {
        XCTAssertEqual(LabJson.serverCode(Data(#"{"code":"proof-required"}"#.utf8)), "proof-required")
        XCTAssertNil(LabJson.serverCode(Data(#"{"code":"texto livre com espaço"}"#.utf8)))
        XCTAssertNil(LabJson.serverCode(nil))
    }
}

final class RaspCleanRunTests: XCTestCase {
    func testTheLaunchArgumentIsOptInAndBounded() {
        XCTAssertNil(RaspCleanRun.launchCount(arguments: ["app", "-labauto"]))
        XCTAssertEqual(RaspCleanRun.launchCount(arguments: ["app", "-labrasp"]), 100)
        XCTAssertEqual(RaspCleanRun.launchCount(arguments: ["app", "-labrasp", "20"]), 20)
        XCTAssertEqual(RaspCleanRun.launchCount(arguments: ["app", "-labrasp", "-labauto"]), 100)
        for bad in ["0", "501", "abc", "1e2"] {
            XCTAssertNil(RaspCleanRun.launchCount(arguments: ["app", "-labrasp", bad]), bad)
        }
    }

    func testTheLinesAreTheAndroidFormatTheEvaluatorReads() {
        let lines = RaspCleanRun.lines(run: 7, observations: [
            (id: "root_indicated", state: "NOT_DETECTED", indicators: "none", partial: nil),
            (id: "binary_integrity", state: "DETECTED", indicators: "profile_embedded", partial: nil),
            (id: "dyld_injection", state: "UNKNOWN", indicators: "none", partial: "foreign_image,hook_image"),
        ], micros: 1234)
        XCTAssertEqual(lines, [
            "sentomaru.run.007.root_indicated=NOT_DETECTED|none|-",
            "sentomaru.run.007.binary_integrity=DETECTED|profile_embedded|-",
            "sentomaru.run.007.dyld_injection=UNKNOWN|none|foreign_image,hook_image",
            "sentomaru.cost.007=1234",
        ])
    }

    func testNothingButFixedCodesEverLeaves() {
        let lines = RaspCleanRun.lines(run: 1, observations: [
            (id: "jailbreak_artifacts", state: "DETECTED", indicators: "/var/jb/usr/bin/ssh", partial: "Serial ABC123"),
            (id: "dyld_injection", state: "DETECTED", indicators: "hook_image,Substrate", partial: ""),
        ], micros: -5)
        XCTAssertEqual(lines[0], "sentomaru.run.001.jailbreak_artifacts=DETECTED|-|-")
        XCTAssertEqual(lines[1], "sentomaru.run.001.dyld_injection=DETECTED|-|-")
        XCTAssertEqual(lines[2], "sentomaru.cost.001=0")
    }

    func testTheSummaryCountsPerCapability() {
        var lines: [String] = []
        for run in 1...3 {
            lines += RaspCleanRun.lines(run: run, observations: [
                (id: "root_indicated", state: "NOT_DETECTED", indicators: "none", partial: nil),
                (id: "binary_integrity", state: run == 2 ? "DETECTED" : "UNKNOWN", indicators: nil, partial: "signature_missing"),
            ], micros: 10)
        }
        let rows = RaspCleanRun.summary(lines: lines)
        XCTAssertEqual(rows.map(\.id), ["root_indicated", "binary_integrity"])
        XCTAssertEqual(rows[0].total, 3); XCTAssertEqual(rows[0].detected, 0); XCTAssertEqual(rows[0].unknown, 0)
        XCTAssertEqual(rows[1].detected, 1); XCTAssertEqual(rows[1].unknown, 2)
    }
}
