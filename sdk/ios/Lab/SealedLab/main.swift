// #753 (w205): laboratório iOS de assets selados e integridade do pacote, só simulador. Lê o que `sentomaru seal-ios` selou
// no build (Reader.forBundle), confere que outra versão do vínculo não abre e coleta o sinal local de integridade do pacote;
// grava só resumos (digests, códigos e estados) em Documents/sealed-lab.json. Nada de rede, chave ou segredo; o conteúdo
// selado é um fixture de laboratório.
import CryptoKit
import Foundation
import Sentomaru
import UIKit

final class SealedDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let out = docs.appendingPathComponent("sealed-lab.json")
        try? FileManager.default.removeItem(at: out)
        DispatchQueue.global().async {
            var body: [String: Any] = [:]
            func outcome(_ block: () throws -> Any?) -> Any {
                do { return try block() ?? NSNull() } catch let failure as SentomaruSealed.Failure { return "error:" + failure.code } catch {
                    return "error:other"
                }
            }
            if let reader = SentomaruSealed.Reader.forBundle() {
                body["binding"] = [Bundle.main.bundleIdentifier ?? "", Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""]
                body["catalogoSha256"] = outcome {
                    SHA256.hash(data: try reader.bytes("assets/catalogo.json")).map { String(format: "%02x", $0) }.joined()
                }
                body["saudacao"] = outcome { try reader.string("saudacao") }
                body["ausente"] = outcome { try reader.string("ausente") }
                body["arquivoAusente"] = outcome { try reader.bytes("assets/nao-selado.json") }
                // The same entries under the next versionCode: another key, so the header fails its tag.
                let stale = SentomaruSealed.Reader(package: Bundle.main.bundleIdentifier ?? "", versionCode: 8,
                                                   root: Bundle.main.resourceURL!)
                body["outraVersao"] = outcome { try stale.bytes("assets/catalogo.json") }
                body["plainInBundle"] = FileManager.default.fileExists(atPath: Bundle.main.bundleURL.appendingPathComponent("assets/catalogo.json").path)
            } else {
                body["binding"] = NSNull()
            }
            let integrity = SentomaruBundleIntegrity.check(expected: .init(bundleId: "br.com.ebees.sentomaru.sealedlab"))
            body["bundleIntegrity"] = ["state": integrity.state.rawValue, "indicators": integrity.indicators, "partial": integrity.partial]
            if let data = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys]) {
                try? data.write(to: out, options: .atomic)
            }
        }
        return true
    }
}

@objc(SealedSceneDelegate)
final class SealedSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(SealedDelegate.self))
