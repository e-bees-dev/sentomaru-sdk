import Foundation
import os

/// Laboratório de eventos (app/lab), lado iOS: a ponte do app com o aparelho, par do `SentomaruLabModule.kt`.
/// `log` escreve a linha no log do sistema (subsistema `br.com.ebees.sentomaru.lab`, categoria = a tag `SentomaruLab` ou
/// `SentomaruSmoke`) e a copia em `Documents/lab.log`; `launchFlags` lê os argumentos de lançamento `-labauto` e
/// `-labpolicy`; `readConfig` devolve o `lab-config.json` (`Documents/` vale mais que o do pacote do app). O texto já
/// vem sem valor secreto do lado JS; aqui não há decisão nenhuma.
@objc(SentomaruLab)
public final class SentomaruLab: NSObject {
    private static let configFile = "lab-config.json"
    private static let logFile = "lab.log"
    private static let queue = DispatchQueue(label: "br.com.ebees.sentomaru.lab.log")

    @objc public static func requiresMainQueueSetup() -> Bool { false }

    private static var documents: URL? { FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first }

    @objc(log:line:)
    public func log(_ tag: String, line: String) {
        Logger(subsystem: "br.com.ebees.sentomaru.lab", category: tag).info("\(line, privacy: .public)")
        guard let url = Self.documents?.appendingPathComponent(Self.logFile) else { return }
        let stamp = Self.stamp()
        Self.queue.async {
            let data = Data("\(stamp) \(tag) \(line)\n".utf8)
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: data)
            } else {
                try? data.write(to: url)
            }
        }
    }

    @objc(launchFlags:rejecter:)
    public func launchFlags(resolver: @escaping @Sendable @convention(block) (Any?) -> Void, rejecter: @escaping @Sendable @convention(block) (String?, String?, Error?) -> Void) {
        let args = ProcessInfo.processInfo.arguments
        resolver(["auto": args.contains("-labauto"), "policy": args.contains("-labpolicy"), "filesDir": Self.documents?.path ?? ""])
    }

    @objc(readConfig:rejecter:)
    public func readConfig(resolver: @escaping @Sendable @convention(block) (Any?) -> Void, rejecter: @escaping @Sendable @convention(block) (String?, String?, Error?) -> Void) {
        let onDevice = Self.documents?.appendingPathComponent(Self.configFile)
        let bundled = Bundle.main.url(forResource: "lab-config", withExtension: "json")
        for case let url? in [onDevice, bundled] {
            if let text = try? String(contentsOf: url, encoding: .utf8) { resolver(text); return }
        }
        resolver(NSNull())
    }

    private static func stamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss"
        return f.string(from: Date())
    }
}
