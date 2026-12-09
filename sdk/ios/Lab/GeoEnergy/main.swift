// Energia do cabeçalho `x-sentomaru-location` no iPhone (só laboratório). Assina requisições em blocos alternados, com e sem o
// cabeçalho (ponto SINTÉTICO), sem rede e sem posição do aparelho, com a chave no Secure Enclave. A inscrição é local (grant
// inventado). A energia é a que o kernel atribui ao processo (TASK_POWER_INFO_V2, nanojoules): não inclui o Secure Enclave,
// o rádio nem a tela. Imprime só números.
import Foundation
import Sentomaru
import UIKit

private struct NoAttest: AppAttestService {
    var isSupported: Bool { true }
    func generateKey() async throws -> String { Data(repeating: 1, count: 32).base64EncodedString() }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data(repeating: 2, count: 64) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { Data(repeating: 3, count: 64) }
}

private final class Memory: InstallationStore, @unchecked Sendable {
    private var record: InstallationRecord?
    func read() throws -> InstallationRecord? { record }
    func write(_ value: InstallationRecord?) throws { record = value }
}

private func energyNanojoules() -> Double {
    var info = task_power_info_v2()
    var count = mach_msg_type_number_t(MemoryLayout<task_power_info_v2>.size / MemoryLayout<natural_t>.size)
    let result = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(mach_task_self_, task_flavor_t(TASK_POWER_INFO_V2), $0, &count)
        }
    }
    return result == KERN_SUCCESS ? Double(info.task_energy) : -1
}

private func cpuSeconds() -> Double {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    return Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6
}

private func say(_ line: String) { print("energy \(line)"); fflush(stdout) }

private func run() async {
    do {
        let config = try SentomaruConfig(organization: "org-a", app: "app-a", environment: "hml", allowedHosts: ["lab.invalid"],
                                         enrollmentUrl: "https://lab.invalid/v1/org-a/app-a/hml/installations")
        let keys = SecureEnclaveKeys(service: "br.com.ebees.sentomaru.geoenergy")
        let client = SentomaruClient(config: config, keys: keys, store: Memory(), appAttest: NoAttest())
        let challenge = try EnrollmentChallenge(id: UUID().uuidString.lowercased(), token: Data(repeating: 7, count: 32).base64EncodedString(),
                                                attestationChallenge: Data(repeating: 9, count: 32), expiresAt: Date().addingTimeInterval(60))
        _ = try await client.enroll(challenge) { _ in
            try EnrollmentGrant(installationId: UUID().uuidString.lowercased(), keyId: challenge.id,
                                sessionId: UUID().uuidString.lowercased(), hardwareStatus: "unknown", attestationStatus: "notEvaluated")
        }
        let transport = SentomaruTransport(config: config)
        let off = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral)
        let on = SentomaruURLSession(client: client, transport: transport, configuration: .ephemeral, location: SentomaruLocationSharing {
            SentomaruLocationFix(latitude: -23.5505, longitude: -46.6333, accuracyMeters: 25)
        })
        var request = URLRequest(url: URL(string: "https://lab.invalid/orders")!)
        request.httpMethod = "POST"
        request.httpBody = Data("{}".utf8)
        for _ in 0..<200 { _ = try await off.signed(request, operation: "checkout") }
        let pairs = 12, count = 1500
        for pair in 0..<pairs {
            for geo in pair % 2 == 0 ? ["off", "on"] : ["on", "off"] {
                let session = geo == "on" ? on : off
                var headers = 0
                let energy = energyNanojoules(), cpu = cpuSeconds(), start = DispatchTime.now().uptimeNanoseconds
                for _ in 0..<count {
                    let signed = try await session.signed(request, operation: "checkout")
                    if signed.value(forHTTPHeaderField: "x-sentomaru-location") != nil { headers += 1 }
                }
                let wall = Double(DispatchTime.now().uptimeNanoseconds - start) / 1e6
                say("run pair=\(pair) geo=\(geo) count=\(count) withHeader=\(headers) energyNj=\(Int(energyNanojoules() - energy)) cpuMs=\(Int((cpuSeconds() - cpu) * 1000)) wallMs=\(Int(wall)) thermal=\(ProcessInfo.processInfo.thermalState.rawValue)")
                try await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
        try await client.reset()
        say("done")
    } catch { say("failed \(error)") }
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
