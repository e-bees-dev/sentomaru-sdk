// w204 (G18) no iPhone: inscrição contra a pilha LOCAL do Mac (nunca HML nem produção), pelo consumidor sintético do
// `verification/run_w204_device.py` na rede local, com o certificado autoassinado fixado (LabPin). `SentomaruClient.live` declara o
// UUID do Keychain (`KeychainDeviceIdentifier`) como `deviceId`. Argumentos do lançamento: `-w204subject <conta>`,
// `-w204scope <org>/<app>/<env>` e `-w204port <porta do consumidor do escopo>`. Imprime só palavras fixas, o id da instalação e o status HTTP: nunca o UUID, chave ou assinatura.
import Foundation
import Sentomaru
import UIKit

struct Config: Decodable { let host: String; let pinSha256: String }

private final class Pinned: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let (d, c) = LabPin.disposition(for: challenge); completionHandler(d, c)
    }
}

private struct Failure: Error { let step: String }

private func say(_ line: String) { print("w204 \(line)"); fflush(stdout) }

private func argument(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let index = args.firstIndex(of: name), index + 1 < args.count else { return nil }
    return args[index + 1]
}

private func code(_ data: Data) -> String {
    ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])?["code"] as? String ?? "-"
}

private func run() async {
    do {
        guard let path = Bundle.main.path(forResource: "lab-config", ofType: "json") else { throw Failure(step: "config") }
        let cfg = try JSONDecoder().decode(Config.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
        guard let subject = argument("-w204subject"), let scopeText = argument("-w204scope"), let port = argument("-w204port").flatMap(Int.init)
        else { throw Failure(step: "arguments") }
        let base = "https://\(cfg.host):\(port)"
        let scope = scopeText.split(separator: "/").map(String.init)
        guard scope.count == 3 else { throw Failure(step: "scope") }
        LabPin.set(host: cfg.host, sha256: cfg.pinSha256)
        LabPin.installTrustHook()
        let plain = URLSession(configuration: .ephemeral, delegate: Pinned(), delegateQueue: nil)
        let prefix = "/v1/\(scope[0])/\(scope[1])/\(scope[2])"
        let config = try SentomaruConfig(organization: scope[0], app: scope[1], environment: scope[2], allowedHosts: [cfg.host],
                                         enrollmentUrl: base + prefix + "/installations")
        let client = try SentomaruClient.live(config: config)
        let transport = SentomaruTransport(config: config)
        try await client.reset()

        // The first call may wait for the person to allow the local network.
        var challengeData: Data?
        for _ in 0..<40 where challengeData == nil {
            var request = URLRequest(url: URL(string: base + "/api/consumer/challenge")!)
            request.httpMethod = "POST"
            request.httpBody = try JSONSerialization.data(withJSONObject: ["subject": subject, "tenant": "tenant-w204"])
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if let (data, response) = try? await plain.data(for: request) {
                let status = (response as! HTTPURLResponse).statusCode
                guard status == 201 else { throw Failure(step: "challenge-\(status)") }
                challengeData = data
            } else {
                say("waiting network")
                try await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
        guard let challengeData, let json = try JSONSerialization.jsonObject(with: challengeData) as? [String: Any],
              let id = json["id"] as? String, let token = json["token"] as? String,
              let attestation = (json["attestationChallenge"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let expires = json["expiresAt"] as? String else { throw Failure(step: "challenge-shape") }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let until = formatter.date(from: expires) ?? ISO8601DateFormatter().date(from: expires) ?? Date().addingTimeInterval(60)
        let grant = try await client.enroll(try EnrollmentChallenge(id: id, token: token, attestationChallenge: attestation, expiresAt: until),
                                            send: transport.enroll)

        let session = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral)
        var request = URLRequest(url: URL(string: base + prefix + "/operations/submit")!)
        request.httpMethod = "POST"
        request.httpBody = Data("{\"value\":1}".utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var signed = try await session.signed(request, operation: "submit")
        // The synthetic consumer's evaluation context (stripped before the API): the account of this installation.
        signed.setValue(subject, forHTTPHeaderField: "X-Consumer-Subject")
        signed.setValue("tenant-w204", forHTTPHeaderField: "X-Consumer-Tenant")
        let (data, response) = try await plain.data(for: signed)
        say("ENROLL installationId=\(grant.installationId) scope=\(scopeText) op.http=\((response as! HTTPURLResponse).statusCode) op.code=\(code(data))")
    } catch let failure as Failure {
        say("failed \(failure.step)")
    } catch let error as SentomaruError {
        say("failed sdk \(error)")
    } catch {
        say("failed \((error as NSError).domain) \((error as NSError).code)")
    }
    say("done")
    exit(0)
}

final class Delegate: UIResponder, UIApplicationDelegate {}

@objc(W204SceneDelegate)
final class W204SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        window = UIWindow(windowScene: windowScene)
        window?.rootViewController = UIViewController()
        window?.makeKeyAndVisible()
        Task.detached { await run() }
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(Delegate.self))
