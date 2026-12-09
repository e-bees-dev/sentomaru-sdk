// Sonda de localização do iOS (só simulador, só laboratório). Lê o que `SentomaruLocationSharing.system()` poria no
// cabeçalho e grava em Documents só o NOME do ponto sintético (nunca uma coordenada): sem rede, chave ou credencial.
import CoreLocation
import Foundation
@testable import Sentomaru
import UIKit

private let points = ["centro": (-23.5505, -46.6333), "fora": (-22.9, -43.2), "fronteira": (-23.09634, -46.6333)]

private func name(of header: String?) -> String? {
    guard let header, let json = try? JSONSerialization.jsonObject(with: Data(header.utf8)) as? [String: Any],
          let lat = json["latitude"] as? Double, let lon = json["longitude"] as? Double else { return nil }
    return points.first { abs($0.value.0 - lat) <= 0.0001 && abs($0.value.1 - lon) <= 0.0001 }?.key ?? "outro"
}

private func cpuSeconds() -> Double {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    return Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6
}

final class ProbeDelegate: UIResponder, UIApplicationDelegate, CLLocationManagerDelegate {
    let manager = CLLocationManager()
    let sharing = SentomaruLocationSharing.system()
    let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    var timer: Timer?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        manager.delegate = self
        timer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in self?.tick() }
        return true
    }

    // The app's own updates (the SDK never asks for any): without a recent fix the system has nothing to give.
    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        if [.authorizedWhenInUse, .authorizedAlways].contains(manager.authorizationStatus) { manager.startUpdatingLocation() }
    }

    // As the signer does: the header is read inside an async task, off the main thread.
    func tick() {
        let granted = [.authorizedWhenInUse, .authorizedAlways].contains(manager.authorizationStatus)
        Task.detached { [self] in
            let header = sharing.headerValue(for: "evaluate")
            write(["pid": getpid(), "granted": granted, "header": header != nil, "point": name(of: header) ?? NSNull(),
                   "mainThread": pthread_main_np() != 0], "state.json")
            let go = docs.appendingPathComponent("bench")
            if (try? FileManager.default.removeItem(at: go)) != nil {
                write(["withHeader": bench(), "headerPresent": header != nil], "bench.json")
            }
        }
    }

    // CPU and wall time of one header read plus encode, as the signer does once per request.
    func bench(_ n: Int = 2000) -> [String: Double] {
        var walls: [Double] = []
        let cpu = cpuSeconds()
        for _ in 0..<n {
            let start = DispatchTime.now().uptimeNanoseconds
            _ = sharing.headerValue(for: "evaluate")
            walls.append(Double(DispatchTime.now().uptimeNanoseconds - start) / 1e6)
        }
        walls.sort()
        return ["n": Double(n), "cpuMsPerRequest": (cpuSeconds() - cpu) * 1000 / Double(n),
                "wallP50Ms": walls[n / 2], "wallP95Ms": walls[n * 95 / 100]]
    }

    func write(_ body: [String: Any], _ file: String) {
        if let data = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys]) {
            try? data.write(to: docs.appendingPathComponent(file), options: .atomic)
        }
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
