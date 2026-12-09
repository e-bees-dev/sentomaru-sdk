// Matriz de geocerca no iPhone (só laboratório, só HML). Os pontos vêm de uma fonte SINTÉTICA do próprio app: o app não
// declara uso de localização e nunca pede a permissão, então a posição real não pode ser lida. Imprime só nome do caso,
// presença e cobertura do cabeçalho e o status HTTP; nunca coordenada, sessão, chave ou assinatura.
import Foundation
import Sentomaru
import UIKit

struct Config: Decodable { let base: String; let host: String; let pinSha256: String }

private final class Pinned: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let (d, c) = LabPin.disposition(for: challenge); completionHandler(d, c)
    }
}

private final class Source: @unchecked Sendable { var fix: SentomaruLocationFix? }

private struct Failure: Error { let step: String }

private let header = "x-sentomaru-location"
private let centre = (-23.5505, -46.6333), far = (-22.9, -43.2), border = (-23.09634, -46.6333)
private func fix(_ p: (Double, Double), _ accuracy: Double = 25) -> SentomaruLocationFix {
    SentomaruLocationFix(latitude: p.0, longitude: p.1, accuracyMeters: accuracy)
}

private func cpuSeconds() -> Double {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    return Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6
}

private func say(_ line: String) { print("geo \(line)"); fflush(stdout) }

private func run() async {
    do {
        guard let path = Bundle.main.path(forResource: "lab-config", ofType: "json") else { throw Failure(step: "config") }
        let cfg = try JSONDecoder().decode(Config.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
        LabPin.set(host: cfg.host, sha256: cfg.pinSha256)
        LabPin.installTrustHook()
        let sid = UUID().uuidString
        let plain = URLSession(configuration: .ephemeral, delegate: Pinned(), delegateQueue: nil)
        let config = try SentomaruConfig(organization: "poc-eval", app: "lab-ios", environment: "hml", allowedHosts: [cfg.host],
                                         enrollmentUrl: cfg.base + "/integrity/v1/poc-eval/lab-ios/hml/installations")
        let client = try SentomaruClient.live(config: config)
        let transport = SentomaruTransport(config: config)
        try await client.reset()

        // The first call may wait for the person to allow the local network.
        var challengeData: Data?
        for _ in 0..<60 where challengeData == nil {
            var request = URLRequest(url: URL(string: cfg.base + "/integrity/challenges")!)
            request.httpMethod = "POST"
            request.httpBody = Data("{}".utf8)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(sid, forHTTPHeaderField: "X-Lab-Session-Id")
            if let (data, response) = try? await plain.data(for: request) {
                let status = (response as! HTTPURLResponse).statusCode
                guard status == 201 else { throw Failure(step: "challenge-\(status)") }
                challengeData = data
            } else { try await Task.sleep(nanoseconds: 3_000_000_000) }
        }
        guard let challengeData, let json = try JSONSerialization.jsonObject(with: challengeData) as? [String: Any],
              let id = json["challengeId"] as? String, let token = json["challenge"] as? String ?? json["token"] as? String,
              let attestation = (json["attestationChallenge"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let expires = json["expiresAt"] as? String else { throw Failure(step: "challenge-shape") }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let until = formatter.date(from: expires) ?? ISO8601DateFormatter().date(from: expires) ?? Date().addingTimeInterval(60)
        _ = try await client.enroll(try EnrollmentChallenge(id: id, token: token, attestationChallenge: attestation, expiresAt: until),
                                    send: transport.enroll)
        say("enrolled")

        let source = Source()
        let synthetic = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral,
                                            location: SentomaruLocationSharing { source.fix })
        // The SDK's own system source on an app without the location permission.
        let system = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral, location: .system())
        func order() -> URLRequest {
            var request = URLRequest(url: URL(string: cfg.base + "/pedidos/geo-1/concluir")!)
            request.httpMethod = "POST"
            request.httpBody = Data("{}".utf8)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            return request
        }
        let cases: [(String, SentomaruURLSession, SentomaruLocationFix?, String?)] = [
            ("dentro", synthetic, fix(centre), nil),
            ("fora", synthetic, fix(far), nil),
            ("fronteira-precisao-cobre", synthetic, fix(border, 1000), nil),
            ("fronteira-precisao-nao-cobre", synthetic, fix(border), nil),
            ("sem-permissao-fonte-do-sistema", system, nil, nil),
            ("fonte-com-posicao", synthetic, fix(far), nil),
            ("fonte-retirada-no-mesmo-processo", synthetic, nil, nil),
            ("cabecalho-alterado", synthetic, fix(centre), "alter"),
            ("cabecalho-retirado", synthetic, fix(centre), "strip"),
            ("coordenada-sem-assinatura", system, nil, "add"),
        ]
        for (name, session, point, tamper) in cases {
            source.fix = point
            var signed = try await session.signed(order(), operation: "concluir_pedido")
            let present = signed.value(forHTTPHeaderField: header) != nil
            let covered = signed.value(forHTTPHeaderField: "Signature-Input")?.contains(header) == true
            if tamper == "alter" { signed.setValue("{\"latitude\":0,\"longitude\":0,\"accuracyMeters\":25}", forHTTPHeaderField: header) }
            if tamper == "strip" { signed.setValue(nil, forHTTPHeaderField: header) }
            if tamper == "add" { signed.setValue("{\"latitude\":-22.9,\"longitude\":-43.2,\"accuracyMeters\":25}", forHTTPHeaderField: header) }
            signed.setValue(sid, forHTTPHeaderField: "X-Lab-Session-Id")
            let (_, response) = try await plain.data(for: signed)
            say("case \(name) signedHeader=\(present) covered=\(covered) status=\((response as! HTTPURLResponse).statusCode)")
            try await Task.sleep(nanoseconds: 1_500_000_000)
        }

        // Cost, no network: signing a request without the header and with it, alternated; and the system source alone.
        let off = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral)
        var totals = [0.0, 0.0, 0.0], cpus = [0.0, 0.0, 0.0]
        let sources = [off, synthetic, system]
        source.fix = fix(centre)
        let rounds = 20, each = 25
        for _ in 0..<rounds {
            for (index, session) in sources.enumerated() {
                let cpu = cpuSeconds(), start = DispatchTime.now().uptimeNanoseconds
                for _ in 0..<each { _ = try await session.signed(order(), operation: "concluir_pedido") }
                totals[index] += Double(DispatchTime.now().uptimeNanoseconds - start) / 1e6
                cpus[index] += (cpuSeconds() - cpu) * 1000
            }
        }
        for (index, name) in ["sem-localizacao", "fonte-sintetica", "fonte-do-sistema-sem-permissao"].enumerated() {
            say(String(format: "cost %@ n=%d wallMsPerRequest=%.3f cpuMsPerRequest=%.3f", name, rounds * each,
                       totals[index] / Double(rounds * each), cpus[index] / Double(rounds * each)))
        }
        try await client.reset()
        say("done")
    } catch let failure as Failure {
        say("failed \(failure.step)")
    } catch let error as SentomaruError {
        say("failed sdk \(error)")
    } catch {
        say("failed \((error as NSError).domain) \((error as NSError).code)")
    }
    exit(0)
}

final class Delegate: UIResponder, UIApplicationDelegate {}

@objc(GeoSceneDelegate)
final class GeoSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        UIApplication.shared.isIdleTimerDisabled = true
        window = UIWindow(windowScene: windowScene)
        window?.rootViewController = UIViewController()
        window?.makeKeyAndVisible()
        Task.detached { await run() }
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(Delegate.self))
