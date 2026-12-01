import Foundation

/// Corridas limpas do RASP no iPhone (`-labrasp [N]`): o app coleta N snapshots com todos os opt-ins e imprime, uma linha por
/// capacidade, no mesmo formato que `verification/rasp_clean_evaluate.py` lê do Android
/// (`sentomaru.run.NNN.<id>=ESTADO|indicadores|parcial`), mais `sentomaru.cost.NNN=<microssegundos>`. Só códigos fixos: nunca
/// caminho, nome de imagem nem serial. Não precisa de `lab-config.json` nem de rede. Nada aqui foi rodado em aparelho.
public enum RaspCleanRun {
    public static let defaultRuns = 100
    public static let maxRuns = 500

    /// `nil` quando `-labrasp` não foi pedido; senão N (padrão 100; um valor que não é número, ou fora de 1...500, é recusado com `nil`).
    public static func launchCount(arguments: [String]) -> Int? {
        guard let i = arguments.firstIndex(of: "-labrasp") else { return nil }
        guard i + 1 < arguments.count, !arguments[i + 1].hasPrefix("-") else { return defaultRuns }
        guard let n = Int(arguments[i + 1]), (1...maxRuns).contains(n) else { return nil }
        return n
    }

    /// Um valor de detalhe só sai se for uma lista de códigos fixos (letras minúsculas, dígitos e `_`, separados por vírgula).
    static func safe(_ value: String?) -> String {
        guard let value, !value.isEmpty else { return "-" }
        let ok = value.split(separator: ",", omittingEmptySubsequences: false).allSatisfy { part in
            !part.isEmpty && part.count <= 32 && part.allSatisfy { $0.isASCII && ($0.isLowercase || $0.isNumber || $0 == "_") }
        }
        return ok ? value : "-"
    }

    public static func lines(run: Int, observations: [(id: String, state: String, indicators: String?, partial: String?)], micros: Int) -> [String] {
        let n = String(format: "%03d", run)
        var out = observations.map { "sentomaru.run.\(n).\($0.id)=\($0.state)|\(safe($0.indicators))|\(safe($0.partial))" }
        out.append("sentomaru.cost.\(n)=\(max(0, micros))")
        return out
    }

    /// Por capacidade: quantas corridas, quantas DETECTED e quantas UNKNOWN (ou ERROR), lidas das próprias linhas.
    public static func summary(lines: [String]) -> [(id: String, total: Int, detected: Int, unknown: Int)] {
        var order: [String] = []
        var counts: [String: (total: Int, detected: Int, unknown: Int)] = [:]
        for line in lines where line.hasPrefix("sentomaru.run.") {
            let parts = line.dropFirst("sentomaru.run.".count).split(separator: "=", maxSplits: 1)
            guard parts.count == 2, let dot = parts[0].firstIndex(of: ".") else { continue }
            let id = String(parts[0][parts[0].index(after: dot)...])
            let state = parts[1].split(separator: "|").first.map(String.init) ?? ""
            if counts[id] == nil { order.append(id); counts[id] = (0, 0, 0) }
            counts[id]!.total += 1
            if state == "DETECTED" { counts[id]!.detected += 1 }
            if state == "UNKNOWN" || state == "ERROR" { counts[id]!.unknown += 1 }
        }
        return order.map { (id: $0, total: counts[$0]!.total, detected: counts[$0]!.detected, unknown: counts[$0]!.unknown) }
    }
}
