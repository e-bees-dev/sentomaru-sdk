import Foundation

/// Falha do próprio laboratório (configuração, ambiente recusado, passo sem pré-requisito). O código vai para o log.
public struct LabFailure: Error, Equatable, Sendable {
    public let code: String
    public init(_ code: String) { self.code = code }
}

/// JSON plano (só membros de texto): a configuração e a resposta do desafio são objetos planos.
public enum LabJson {
    public static func strings(_ data: Data) -> [String: String] {
        guard let object = try? JSONSerialization.jsonObject(with: data), let dict = object as? [String: Any] else { return [:] }
        var out: [String: String] = [:]
        for (k, v) in dict { if let s = v as? String { out[k] = s } }
        return out
    }

    public static func strings(_ text: String) -> [String: String] { strings(Data(text.utf8)) }

    /// O membro `code` de uma recusa do servidor, só se for um token curto (nunca texto livre).
    public static func serverCode(_ body: Data?) -> String? {
        guard let body, let code = strings(body)["code"], !code.isEmpty, code.count <= 60 else { return nil }
        let ok = code.unicodeScalars.allSatisfy { ($0.value < 128) && (CharacterSet.alphanumerics.contains($0) || "_:.-".unicodeScalars.contains($0)) }
        return ok ? code : nil
    }
}

/// Configuração local do laboratório (`lab-config.json`, fora do repositório). Só HML: `requireHml()` recusa qualquer outro
/// ambiente antes de o SDK ser criado.
public struct LabConfig: Sendable, CustomStringConvertible {
    public let organization: String, app: String, environment: String
    public let enrollmentUrl: String, allowedHost: String, challengeUrl: String
    public let labBase: String, demoUser: String, operation: String, signedUrl: String
    /// Só para a pilha local (L58f): SHA-256 (64 hex) do certificado folha autoassinado do backend de ensaio, aceito no lugar da cadeia do sistema, só para `allowedHost`.
    /// Vazio no HML (o certificado do HML é público e a cadeia do sistema vale).
    public var pinSha256: String?

    public static let hml = "hml"
    public static let refusedEnvironment = "RECUSADO-ambiente-nao-hml"

    public var description: String { "LabConfig(valores omitidos)" }

    public var sessionsBase: String { enrollmentUrl.hasSuffix("/installations") ? String(enrollmentUrl.dropLast("/installations".count)) : enrollmentUrl }
    public var renewalUrl: String { sessionsBase + "/sessions" }

    public static func parse(_ json: String) throws -> LabConfig {
        let m = LabJson.strings(json)
        let required = ["organization", "app", "environment", "enrollmentUrl", "allowedHost", "challengeUrl", "labBase"]
        let missing = required.filter { (m[$0] ?? "").trimmingCharacters(in: .whitespaces).isEmpty }
        if !missing.isEmpty { throw LabFailure("config-sem-" + missing.joined(separator: ",")) }
        var labBase = m["labBase"]!
        while labBase.hasSuffix("/") { labBase.removeLast() }
        func opt(_ k: String, _ d: String) -> String { (m[k] ?? "").isEmpty ? d : m[k]! }
        var config = LabConfig(organization: m["organization"]!, app: m["app"]!, environment: m["environment"]!,
                         enrollmentUrl: m["enrollmentUrl"]!, allowedHost: m["allowedHost"]!, challengeUrl: m["challengeUrl"]!,
                         labBase: labBase, demoUser: opt("demoUser", "lab"), operation: opt("operation", "lab_basica"),
                         signedUrl: opt("signedUrl", labBase + "/basica"))
        if let pin = m["pinSha256"]?.lowercased(), !pin.isEmpty {
            guard pin.count == 64, pin.allSatisfy({ $0.isHexDigit }) else { throw LabFailure("pinSha256-invalido") }
            config.pinSha256 = pin
        }
        return config
    }

    /// Recusa tudo que não for HML e a configuração de exemplo, antes de qualquer chamada ao SDK ou à rede.
    public func requireHml() throws {
        if environment != LabConfig.hml { throw LabFailure(LabConfig.refusedEnvironment) }
        let urls = [enrollmentUrl, challengeUrl, labBase, signedUrl]
        if urls.contains(where: { $0.contains("/prod/") || $0.contains("//prod.") || $0.contains("-prod.") }) { throw LabFailure(LabConfig.refusedEnvironment) }
        if allowedHost.hasSuffix(".example") || urls.contains(where: { $0.contains(".example") }) { throw LabFailure("config-de-exemplo") }
    }
}

/// Desafio de enroll: SEMPRE um objeto (nunca uma string). Nenhum valor sai em `description`.
public struct LabChallenge: Sendable, CustomStringConvertible {
    public let id: String, token: String, attestationChallengeB64: String, expiresAtEpochMs: Int64
    public init(id: String, token: String, attestationChallengeB64: String, expiresAtEpochMs: Int64) {
        self.id = id; self.token = token; self.attestationChallengeB64 = attestationChallengeB64; self.expiresAtEpochMs = expiresAtEpochMs
    }
    public var description: String { "LabChallenge(valores omitidos)" }

    /// Resposta de `POST challengeUrl`: `challengeId`→id, `challenge`→token, `attestationChallenge`, `expiresAt`.
    public static func fromResponse(_ data: Data) throws -> LabChallenge {
        let m = LabJson.strings(data)
        guard let id = m["challengeId"], let token = m["challenge"], let att = m["attestationChallenge"], let exp = m["expiresAt"]
        else { throw LabFailure("desafio-incompleto") }
        let iso = ISO8601DateFormatter(); iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plain = ISO8601DateFormatter(); plain.formatOptions = [.withInternetDateTime]
        guard let date = iso.date(from: exp) ?? plain.date(from: exp) else { throw LabFailure("desafio-expiracao-invalida") }
        guard Data(base64Encoded: att) != nil else { throw LabFailure("desafio-invalido") }
        return LabChallenge(id: id, token: token, attestationChallengeB64: att, expiresAtEpochMs: Int64((date.timeIntervalSince1970 * 1000).rounded()))
    }
}

/// Log do laboratório: uma linha por botão, `<botão> OK|ERRO <código>|HTTP <status> [detalhe curto]`. Só nomes e resultados.
/// `scrub` é a rede de segurança: mesmo que um detalhe traga um valor secreto por engano, ele não chega ao console nem ao arquivo.
public final class LabLog: @unchecked Sendable {
    public static let tag = "SentomaruLab"
    public static let smokeTag = "SentomaruSmoke"
    private let console: @Sendable (String) -> Void
    private let persist: @Sendable (String) -> Void
    private let smokeSink: @Sendable (String) -> Void
    private let now: @Sendable () -> String
    private let maxVisible: Int
    private let lock = NSLock()
    private var lines: [String] = []
    public var onChange: (@Sendable () -> Void)?

    public init(console: @escaping @Sendable (String) -> Void, persist: @escaping @Sendable (String) -> Void,
                smokeSink: @escaping @Sendable (String) -> Void = { _ in }, now: @escaping @Sendable () -> String = { "" }, maxVisible: Int = 40) {
        self.console = console; self.persist = persist; self.smokeSink = smokeSink; self.now = now; self.maxVisible = maxVisible
    }

    private var total = 0

    /// Marca a posição atual; `since` devolve as linhas escritas depois dela (para o resumo de um roteiro).
    public func mark() -> Int { lock.lock(); defer { lock.unlock() }; return total }
    public func since(_ mark: Int) -> [String] {
        lock.lock(); defer { lock.unlock() }
        let dropped = total - lines.count
        return Array(lines.dropFirst(max(0, mark - dropped)))
    }

    /// Resultado de um roteiro a partir das linhas dele: `ERRO` se algum passo está em ERRO (lista os passos), senão `OK`; sempre conta os `N/A`.
    public static func summary(_ lines: [String]) -> (outcome: String, detail: String) {
        var erros: [String] = [], na = 0
        let re = try! NSRegularExpression(pattern: #"^(.*?) (ERRO|N/A)(?: |$)"#)
        for l in lines {
            let r = NSRange(l.startIndex..., in: l)
            guard let m = re.firstMatch(in: l, range: r), let n = Range(m.range(at: 1), in: l), let o = Range(m.range(at: 2), in: l) else { continue }
            let name = String(l[n])
            // "Assinar para outro host" termina em ERRO HostNotAllowed quando o SDK recusa, que é o resultado esperado.
            if name == "Assinar para outro host" && l.lowercased().contains("hostnotallowed") { continue }
            if l[o] == "ERRO" { erros.append(name) } else { na += 1 }
        }
        return erros.isEmpty ? ("OK", "N/A=\(na)") : ("ERRO", "passos em ERRO: \(erros.joined(separator: ", ")); N/A=\(na)")
    }

    public func line(_ button: String, _ outcome: String, _ detail: String = "") {
        let text = LabLog.scrub(detail.isEmpty ? "\(button) \(outcome)" : "\(button) \(outcome) \(detail)")
        console(text)
        let stamp = now()
        persist((stamp.isEmpty ? "" : stamp + " ") + LabLog.tag + " " + text)
        lock.lock(); lines.append(text); total += 1; if lines.count > 400 { lines.removeFirst(lines.count - 400) }; lock.unlock()
        onChange?()
    }

    /// Linha do protocolo da fumaça D22 (`SentomaruSmoke`); só o nome do método e o resultado.
    public func smoke(_ line: String) { smokeSink(LabLog.scrub(line)) }

    public func visible() -> [String] { lock.lock(); defer { lock.unlock() }; return Array(lines.suffix(maxVisible)) }

    private static let patterns: [NSRegularExpression] = [
        try! NSRegularExpression(pattern: "(?i)bearer\\s+\\S+"),
        try! NSRegularExpression(pattern: "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
        try! NSRegularExpression(pattern: "[A-Za-z0-9+/_=-]{40,}"),
    ]

    /// Troca por `[oculto]` UUIDs (sessionId, keyId), `Bearer ...` e qualquer sequência longa de base64/hex (chave, assinatura, desafio, token).
    public static func scrub(_ text: String) -> String {
        var out = text
        for p in patterns {
            out = p.stringByReplacingMatches(in: out, range: NSRange(out.startIndex..., in: out), withTemplate: "[oculto]")
        }
        return out
    }
}

/// Argumentos de lançamento: `-labauto` (roteiro completo), `-labpolicy` (roteiro e eventos das políticas), `-labteto` (ensaio do teto: 1 avaliação de `teto_ensaio`)
/// e `-labenroll` (L58f: só inicializar, inscrever e uma requisição assinada válida, contra a pilha local).
/// `-labsteps init,reset,enroll,state,signed,renew,rotate` (L18): só essas ações, nessa ordem; o estado do SDK fica no Keychain entre lançamentos.
public enum LabSteps {
    public static func actions(from arguments: [String]) -> [LabAction]? {
        guard let i = arguments.firstIndex(of: "-labsteps"), i + 1 < arguments.count else { return nil }
        let map: [String: LabAction] = ["init": .initialize, "reset": .reset, "enroll": .enroll, "state": .state, "signed": .signedOk, "renew": .renew, "rotate": .rotate, "gate": .gate, "ifdue": .renewIfDue]
        let list = arguments[i + 1].split(separator: ",").map { map[String($0)] }
        return list.contains(where: { $0 == nil }) || list.isEmpty ? nil : list.compactMap { $0 }
    }
}

/// R14: passo de `-labsteps` com espera (`wait<N>` = N segundos) entre as ações; `actions(from:)` continua só para listas sem espera.
public enum LabStep: Equatable, Sendable { case action(LabAction), wait(Int) }

extension LabSteps {
    public static func steps(from arguments: [String]) -> [LabStep]? {
        guard let i = arguments.firstIndex(of: "-labsteps"), i + 1 < arguments.count else { return nil }
        var out: [LabStep] = []
        for token in arguments[i + 1].split(separator: ",").map(String.init) {
            if token.hasPrefix("wait"), let n = Int(token.dropFirst(4)), (1...300).contains(n) { out.append(.wait(n)); continue }
            guard let one = actions(from: ["-labsteps", token])?.first else { return nil }
            out.append(.action(one))
        }
        return out.isEmpty ? nil : out
    }
}

public enum LaunchMode: Equatable, Sendable {
    case none, auto, policy, capRehearsal, enrollSigned
    public static func from(arguments: [String]) -> LaunchMode {
        if arguments.contains("-labenroll") { return .enrollSigned }
        if arguments.contains("-labpolicy") { return .policy }
        if arguments.contains("-labauto") { return .auto }
        if arguments.contains("-labteto") { return .capRehearsal }
        return .none
    }
}
