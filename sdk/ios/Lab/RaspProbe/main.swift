// Sonda do RASP do iOS (só simulador, só laboratório): espera o arquivo `go` em Documents (a janela para anexar um depurador),
// coleta o snapshot do SDK e grava só capabilityId, estado e detail em Documents/rasp-probe.json. Nada de rede, chave ou segredo.
import Foundation
import Sentomaru
import UIKit

final class ProbeDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let go = docs.appendingPathComponent("go"), out = docs.appendingPathComponent("rasp-probe.json")
        try? FileManager.default.removeItem(at: out)
        DispatchQueue.global().async {
            var waited = 0
            while !FileManager.default.fileExists(atPath: go.path) && waited < 1200 { Thread.sleep(forTimeInterval: 0.1); waited += 1 }
            let snapshot = SignalsCollector().snapshot(iosRasp: true)
            let rows: [[String: Any]] = snapshot.observations.map {
                ["capabilityId": $0.capabilityId, "state": $0.state.rawValue, "detail": $0.detail]
            }
            let body: [String: Any] = ["observations": rows, "catalogVersion": SignalsSnapshot.catalogVersion]
            if let data = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys]) {
                try? data.write(to: out, options: .atomic)
            }
        }
        return true
    }
}

@objc(ProbeSceneDelegate)
final class ProbeSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(ProbeDelegate.self))
