// App de ataque do RASP do iOS (só simulador, só laboratório; verification/rasp/ios/run_rasp_ios_simulator.py).
// Espera o arquivo `go` em Documents (a janela para anexar o lldb), coleta o snapshot do SDK e grava `attack-signals.json`
// (capabilityId, estado, detail e se a biblioteca inerte está carregada). Se existir `pin-config.json`, tenta HTTPS em dois
// servidores locais com o PinnedSessionDelegate
// e com o SentomaruPinnedURLProtocol das pontes híbridas (sessão configurada e `URLSession.shared`) e grava `pin-result.json` (conectou ou foi recusado, e o motivo do evento).
// Se existir `call` (w225-10, F1.5), o próprio app anuncia uma chamada recebida pelo CallKit (`CXProvider`), coleta o snapshot
// com a chamada ativa e, depois de encerrá-la, coleta o `call_active` de novo (`afterEnd`). É uma chamada do app, não de
// operadora nem de outro app: o que o simulador prova é que o `CXCallObserver` vê uma chamada viva e o sinal acende.
// Nada de segredo: a configuração é a de um servidor de laboratório em loopback.
import CallKit
import Foundation
import MachO
import Sentomaru
import UIKit

private func inertImageLoaded() -> Bool {
    (0..<_dyld_image_count()).contains { i in
        guard let name = _dyld_get_image_name(i) else { return false }
        return String(cString: name).contains("libsentomaru-inert")
    }
}

private func writeJSON(_ body: [String: Any], to url: URL) {
    if let data = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys]) {
        try? data.write(to: url, options: .atomic)
    }
}

/// One request on `session`; what the app's code gets back (status, bytes, error) and the events `pins` recorded.
private func attempt(label: String, url: URL, session: URLSession, pins: SentomaruPins?) -> [String: Any] {
    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
    request.timeoutInterval = 10
    let done = DispatchSemaphore(value: 0)
    nonisolated(unsafe) var status = 0
    nonisolated(unsafe) var bytes = 0
    nonisolated(unsafe) var failure = ""
    session.dataTask(with: request) { data, response, error in
        status = (response as? HTTPURLResponse)?.statusCode ?? 0
        bytes = data?.count ?? 0
        if let error = error as NSError? { failure = "\(error.domain):\(error.code)" }
        done.signal()
    }.resume()
    _ = done.wait(timeout: .now() + 20)
    let events = pins?.recentEvents().map { $0.reason.rawValue } ?? []
    return ["label": label, "connected": status == 200, "status": status, "bytes": bytes, "error": failure, "events": events]
}

private func runPinning(config: [String: Any], out: URL) {
    guard let host = config["host"] as? String, let pinOk = config["pin"] as? String, let backup = config["backupPin"] as? String,
          let portOk = config["portOk"] as? Int, let portBad = config["portBad"] as? Int,
          let ok = URL(string: "https://\(host):\(portOk)/"), let bad = URL(string: "https://\(host):\(portBad)/") else { return }
    let section: [String: Any] = ["version": "1", "expiration": config["expiration"] as? String ?? "2099-01-01",
        "domains": [["host": host, "includeSubdomains": false, "pins": [pinOk], "backupPins": [backup]]]]
    guard let data = try? JSONSerialization.data(withJSONObject: section), let json = String(data: data, encoding: .utf8) else { return }
    var rows: [[String: Any]] = []
    for (label, url) in [("pin_ok", ok), ("pin_bad", bad)] {
        // One SentomaruPins per attempt: the events of the first never leak into the second.
        guard let pins = try? SentomaruPins.fromProfileSection(section) else { continue }
        let session = URLSession(configuration: .ephemeral, delegate: PinnedSessionDelegate(pins: pins), delegateQueue: nil)
        rows.append(attempt(label: label, url: url, session: session, pins: pins))
        session.finishTasksAndInvalidate()
    }
    // w226-7, the hybrid bridges. React Native: the session configuration of the bridge. `install` makes new pins each time.
    for (label, url) in [("bridge_session_ok", ok), ("bridge_session_bad", bad)] {
        guard let pins = try? SentomaruHybridPinning.install(profileSectionJson: json) else { continue }
        let session = URLSession(configuration: SentomaruHybridPinning.sessionConfiguration())
        rows.append(attempt(label: label, url: url, session: session, pins: pins))
        session.finishTasksAndInvalidate()
    }
    // Capacitor and Cordova: `URLSession.shared` with the protocol registered.
    SentomaruHybridPinning.registerForSharedSession()
    for (label, url) in [("bridge_shared_ok", ok), ("bridge_shared_bad", bad)] {
        guard let pins = try? SentomaruHybridPinning.install(profileSectionJson: json) else { continue }
        rows.append(attempt(label: label, url: url, session: .shared, pins: pins))
    }
    // Control, last: without pinning the other certificate is accepted, so the refusals above are the pin's.
    URLProtocol.unregisterClass(SentomaruPinnedURLProtocol.self)
    let plain = URLSession(configuration: .ephemeral)
    rows.append(attempt(label: "unpinned_control", url: bad, session: plain, pins: nil))
    plain.finishTasksAndInvalidate()
    writeJSON(["attempts": rows], to: out)
}

/// F1.5: uma chamada recebida anunciada pelo próprio app. Guarda o provider vivo enquanto a chamada existe.
final class LabCall: NSObject, CXProviderDelegate {
    private let provider: CXProvider
    private let uuid = UUID()

    override init() {
        let configuration = CXProviderConfiguration()
        configuration.supportsVideo = false
        configuration.maximumCallsPerCallGroup = 1
        provider = CXProvider(configuration: configuration)
        super.init()
        provider.setDelegate(self, queue: nil)
    }

    func providerDidReset(_ provider: CXProvider) {}

    /// Anuncia a chamada; devolve o erro do CallKit em texto fechado ("" quando aceitou).
    func report() -> String {
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: "sentomaru-lab")
        update.hasVideo = false
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var failure = "timeout"
        provider.reportNewIncomingCall(with: uuid, update: update) { error in
            failure = (error as NSError?).map { "\($0.domain):\($0.code)" } ?? ""
            done.signal()
        }
        _ = done.wait(timeout: .now() + 15)
        return failure
    }

    func end() { provider.reportCall(with: uuid, endedAt: Date(), reason: .remoteEnded) }

    /// Espera o `CXCallObserver` ver (ou deixar de ver) uma chamada viva, até 10 s.
    static func waitObserver(live: Bool) -> Bool {
        for _ in 0..<100 {
            if CXCallObserver().calls.contains(where: { !$0.hasEnded }) == live { return true }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return false
    }
}

private func row(_ o: SignalObservation) -> [String: Any] { ["capabilityId": o.capabilityId, "state": o.state.rawValue, "detail": o.detail] }

final class AttackDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let go = docs.appendingPathComponent("go")
        let signals = docs.appendingPathComponent("attack-signals.json"), pinOut = docs.appendingPathComponent("pin-result.json")
        let pinConfig = docs.appendingPathComponent("pin-config.json"), callFlag = docs.appendingPathComponent("call")
        for old in [signals, pinOut] { try? FileManager.default.removeItem(at: old) }
        DispatchQueue.global().async {
            var waited = 0
            while !FileManager.default.fileExists(atPath: go.path) && waited < 1200 { Thread.sleep(forTimeInterval: 0.1); waited += 1 }
            var call: LabCall?
            var extra: [String: Any] = [:]
            if FileManager.default.fileExists(atPath: callFlag.path) {
                let lab = LabCall()
                let failure = lab.report()
                extra["callReport"] = failure.isEmpty ? "accepted" : failure
                extra["observerSawCall"] = failure.isEmpty && LabCall.waitObserver(live: true)
                call = lab
            }
            // w225-10: the session group too (`location_mock`, `call_active`), as an app that opts in collects it.
            let snapshot = SignalsCollector().snapshot(session: true, iosRasp: true)
            if let lab = call {
                lab.end()
                extra["observerSawEnd"] = LabCall.waitObserver(live: false)
                extra["afterEnd"] = SignalsCollector().snapshot(session: true).observations
                    .filter { $0.capabilityId == "call_active" }.map(row)
            }
            writeJSON(["observations": snapshot.observations.map(row), "catalogVersion": SignalsSnapshot.catalogVersion,
                       "injectedImageLoaded": inertImageLoaded()].merging(extra) { a, _ in a }, to: signals)
            if let data = try? Data(contentsOf: pinConfig), let config = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                runPinning(config: config, out: pinOut)
            }
        }
        return true
    }
}

@objc(AttackSceneDelegate)
final class AttackSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AttackDelegate.self))
