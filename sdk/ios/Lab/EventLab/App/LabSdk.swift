import EventLabKit
import Foundation
import MachO
import Sentomaru

/// Recusa todo redirecionamento: um 3xx volta ao chamador e o corpo assinado nunca vai para outro lugar.
private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let (d, c) = LabPin.disposition(for: challenge); completionHandler(d, c)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

/// A `LabPort` sobre o SDK iOS real. O estado de enroll fica no Keychain/Secure Enclave do SDK; aqui só há o cliente, o
/// `SentomaruURLSession` e as chamadas de rede do laboratório. Nenhum valor é registrado.
final class LabSdk: LabPort, @unchecked Sendable {
    private struct Wired { let cfg: LabConfig; let client: SentomaruClient; let transport: SentomaruTransport; let session: SentomaruURLSession }
    private let lock = NSLock()
    private var wired: Wired?
    private let plain = URLSession(configuration: URLSessionConfiguration.ephemeral, delegate: NoRedirect(), delegateQueue: nil)

    private func w() throws -> Wired {
        lock.lock(); defer { lock.unlock() }
        guard let wired else { throw LabFailure("nao-inicializado") }
        return wired
    }

    private func store(_ value: Wired) { lock.lock(); wired = value; lock.unlock() }

    func initialize(_ config: LabConfig) async throws {
        try config.requireHml()
        let sdkConfig = try SentomaruConfig(organization: config.organization, app: config.app, environment: config.environment,
                                            allowedHosts: [config.allowedHost], enrollmentUrl: config.enrollmentUrl, renewalUrl: config.renewalUrl)
        let client = try SentomaruClient.live(config: sdkConfig)
        LabPin.set(host: config.allowedHost, sha256: config.pinSha256) // só pilha local: vazio no HML
        if config.pinSha256 != nil { LabPin.installTrustHook() }
        let transport = SentomaruTransport(config: sdkConfig)
        let session = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral)
        store(Wired(cfg: config, client: client, transport: transport, session: session))
    }

    func state() async throws -> String { try await w().client.state().rawValue }

    func fetchChallenge() async throws -> LabChallenge {
        let cfg = try w().cfg
        guard let url = URL(string: cfg.challengeUrl) else { throw LabFailure("desafio-url") }
        var req = URLRequest(url: url); req.httpMethod = "POST"; req.httpBody = Data("{}".utf8)
        req.setValue("application/json", forHTTPHeaderField: "Content-Type"); req.setValue(cfg.demoUser, forHTTPHeaderField: "X-Demo-User")
        let (data, response) = try await plain.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 201 else { throw LabFailure("desafio-HTTP-\(status)") }
        return try LabChallenge.fromResponse(data)
    }

    private func sdkChallenge(_ c: LabChallenge) throws -> EnrollmentChallenge {
        guard let att = Data(base64Encoded: c.attestationChallengeB64) else { throw LabFailure("desafio-invalido") }
        return try EnrollmentChallenge(id: c.id, token: c.token, attestationChallenge: att, expiresAt: Date(timeIntervalSince1970: Double(c.expiresAtEpochMs) / 1000))
    }

    private static let grantFields = ["installationId", "keyId", "sessionId", "hardwareStatus", "attestationStatus"]

    /// Nomes dos campos do grant e os valores dos dois status (conjuntos fixos do SDK: nunca identificador, chave ou sessão).
    private static func grantSummary(_ g: EnrollmentGrant) -> [String] {
        grantFields + ["hardwareStatus=\(g.hardwareStatus)", "attestationStatus=\(g.attestationStatus)"]
    }

    func enroll(_ challenge: LabChallenge) async throws -> [String] {
        let x = try w(); let g = try await x.client.enroll(try sdkChallenge(challenge), send: x.transport.enroll); return LabSdk.grantSummary(g)
    }

    func rotate(_ challenge: LabChallenge) async throws -> [String] {
        let x = try w(); let g = try await x.client.rotate(try sdkChallenge(challenge), send: x.transport.enroll); return LabSdk.grantSummary(g)
    }

    func renewSession() async throws {
        let x = try w(); try await x.client.markGrantStale(); _ = try await x.client.renew(send: x.transport.renew)
    }

    func renewalGate() async throws -> String {
        let c = try w().client
        let g = try await c.renewalGate()
        return "needsRenewal=\(try await c.needsRenewal()) canRenewNow=\(g.canRenewNow) backingOff=\(g.backingOff) lastFailure=\(g.lastFailure ?? "-")"
    }

    func renewIfDue() async throws -> String {
        let x = try w()
        return try await x.client.renewIfDue(send: x.transport.renew) == nil ? "nil (nada devido, nenhuma chamada)" : "renovou"
    }

    func reset() async throws { try await w().client.reset() }

    func collectSignals() async throws -> Int { SignalsCollector().snapshot().observations.count }

    /// D-19 (laboratório): N coletas com `instrumentation: true`; devolve o resumo por (sinal, estado, chaves de detail), o custo e `systemhook_image`.
    func d19Probe(runs: Int) async throws -> [String] {
        var tally: [String: Int] = [:]
        var millis: [Int] = []
        for _ in 0..<runs {
            let started = Date()
            let snapshot = SignalsCollector().snapshot(instrumentation: true)
            millis.append(Int(Date().timeIntervalSince(started) * 1000))
            for o in snapshot.observations where o.capabilityId == "root_indicated" || o.capabilityId == "native_instrumentation" {
                let detail = o.detail.keys.sorted().map { "\($0)=\(o.detail[$0]!)" }.joined(separator: ",")
                tally["\(o.capabilityId) \(o.state.rawValue) {\(detail)}", default: 0] += 1
            }
        }
        var lines = tally.keys.sorted().map { "\(tally[$0]!)x \($0)" }
        let sorted = millis.sorted()
        lines.append("ms min=\(sorted.first ?? 0) median=\(sorted.isEmpty ? 0 : sorted[sorted.count / 2]) max=\(sorted.last ?? 0) runs=\(runs)")
        var systemhook = false
        for i in 0..<_dyld_image_count() {
            if let name = _dyld_get_image_name(i), String(cString: name).lowercased().contains("systemhook") { systemhook = true }
        }
        lines.append("systemhook_image=\(systemhook) images=\(_dyld_image_count())")
        return lines
    }

    func snapshot(rasp: Bool) async throws -> [String] {
        let s = SignalsCollector().snapshot(rasp: rasp)
        return ["catalogVersion", "collectedAt", "durationMs", "observations=\(s.observations.count)"]
    }

    func hasSessionId() async throws -> Bool { try await w().client.sessionId() != nil }

    private func urlRequest(_ r: LabRequest, demoUser: String) throws -> URLRequest {
        guard let url = URL(string: r.url) else { throw LabFailure("url-invalida") }
        var req = URLRequest(url: url); req.httpMethod = "POST"; req.httpBody = Data(r.body.utf8)
        req.setValue("application/json", forHTTPHeaderField: "Content-Type"); req.setValue(demoUser, forHTTPHeaderField: "X-Demo-User")
        if let id = r.operationId { req.setValue(id, forHTTPHeaderField: "x-sentomaru-operation-id") }
        // Com sinais: o snapshot RASP vai em x-sentomaru-signals (`signals:` do SDK monta o padrão; aqui pedimos o RASP) e é assinado junto.
        if r.includeSignals { req.setValue(try SignalsCollector().snapshot(rasp: true, instrumentation: true, iosRasp: true,
                                                             bundleIntegrity: SentomaruBundleIntegrity.Expected(bundleId: Bundle.main.bundleIdentifier)).headerValue(), forHTTPHeaderField: "x-sentomaru-signals") }
        return req
    }

    func post(_ request: LabRequest) async throws -> LabPost {
        let x = try w()
        let (data, response) = try await x.session.data(for: try urlRequest(request, demoUser: x.cfg.demoUser), operation: request.operation)
        return LabPost(status: response.statusCode, code: LabJson.serverCode(data))
    }

    func signFrozen(_ request: LabRequest) async throws -> LabSigned {
        let x = try w()
        _ = try? await x.client.renewIfDue(send: x.transport.renew)
        let body = Data(request.body.utf8)
        let optional = request.operationId.map { ["x-sentomaru-operation-id": $0] } ?? [:]
        let signed = try await x.client.sign(method: "POST", targetURI: request.url, operation: request.operation, body: body, optional: optional)
        return LabSigned(url: request.url, body: body, headers: signed.headers)
    }

    func sendFrozen(_ signed: LabSigned, bodyOverride: Data?) async throws -> LabPost {
        let x = try w()
        guard let url = URL(string: signed.url) else { throw LabFailure("url-invalida") }
        var req = URLRequest(url: url); req.httpMethod = "POST"; req.httpBody = bodyOverride ?? signed.body
        req.setValue(x.cfg.demoUser, forHTTPHeaderField: "X-Demo-User")
        for (n, v) in signed.headers { req.setValue(v, forHTTPHeaderField: n) }
        return try await run(req)
    }

    func postUnsigned(url: String, body: String) async throws -> LabPost {
        let cfg = try w().cfg
        guard let u = URL(string: url) else { throw LabFailure("url-invalida") }
        var req = URLRequest(url: u); req.httpMethod = "POST"; req.httpBody = Data(body.utf8)
        req.setValue("application/json", forHTTPHeaderField: "Content-Type"); req.setValue(cfg.demoUser, forHTTPHeaderField: "X-Demo-User")
        return try await run(req)
    }

    private func run(_ req: URLRequest) async throws -> LabPost {
        let (data, response) = try await plain.data(for: req)
        return LabPost(status: (response as? HTTPURLResponse)?.statusCode ?? 0, code: LabJson.serverCode(data.count > 4096 ? nil : data))
    }
}
