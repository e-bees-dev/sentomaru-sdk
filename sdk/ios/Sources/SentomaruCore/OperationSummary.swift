import CryptoKit
import Foundation

/// #833 (the Sentomaru operation-summary contract, v1): the summary of an operation WITHOUT an amount that the SDK shows on its
/// confirmation screen and the v3 transaction signature covers by hash, under the same v3 header as the payment summary
/// (`TransactionSummary`, unchanged). Each profile is named by `kind`, always the first key of the canonical form, so no profile's
/// canonical form is another's or the payment one. The app signs a profile only when the server lists it (`summaryKinds` of the
/// transaction-key status). The fields are personal data: held for the call only, never logged, stored or sent; `description`
/// names no value. Nothing is checked at construction: an invalid summary has no `canonical()` and the signer refuses it.
@frozen public enum OperationSummary: Sendable, Equatable, CustomStringConvertible {
    case pixKeyChange(PixKeyChangeSummary)
    case operationApproval(OperationApprovalSummary)

    public static let pixKeyChangeKind = "pix_key_change", operationApprovalKind = "operation_approval"
    public static let maxTextLength = 140, maxKeyLength = 77

    public var kind: String {
        switch self {
        case .pixKeyChange: return Self.pixKeyChangeKind
        case .operationApproval: return Self.operationApprovalKind
        }
    }

    /// The fields as they are shown (text in NFC), or nil when a field is out of its format.
    public func normalized() -> OperationSummary? {
        switch self {
        case .pixKeyChange(let s): return s.normalized().map(OperationSummary.pixKeyChange)
        case .operationApproval(let s): return s.normalized().map(OperationSummary.operationApproval)
        }
    }

    /// The canonical bytes, or nil when a field is out of its format.
    public func canonical() -> Data? {
        switch normalized() {
        case .pixKeyChange(let n)?:
            return Self.json([("kind", kind), ("keyType", n.keyType.rawValue), ("newKey", n.newKey), ("holderName", n.holderName),
                              ("holderInstitution", n.holderInstitution)])
        case .operationApproval(let n)?:
            return Self.json([("kind", kind), ("action", n.action), ("subject", n.subject), ("reference", n.reference),
                              ("counterpartyName", n.counterpartyName)])
        case nil: return nil
        }
    }

    /// SHA-256 of the canonical bytes (what the v3 signature covers), or nil when the summary is invalid.
    public func hash() -> Data? { canonical().map { Data(SHA256.hash(data: $0)) } }

    public var description: String { "OperationSummary(<redacted>)" }

    private static func json(_ pairs: [(String, String?)]) -> Data {
        Data(("{" + pairs.compactMap { key, value in value.map { TransactionSummary.pair(key, $0) } }.joined(separator: ",") + "}").utf8)
    }
}

/// The DICT key types, as the DICT labels them (decision D4: no alias, nothing normalized).
public enum PixKeyType: String, Sendable, CaseIterable {
    case cpf = "CPF", cnpj = "CNPJ", phone = "PHONE", email = "EMAIL", evp = "EVP"

    /// True when `key` is in the DICT format of this type (a CPF with dots, a phone without +55 or an upper-case e-mail is not).
    public func accepts(_ key: String) -> Bool {
        let b = Array(key.utf8)
        guard (1...OperationSummary.maxKeyLength).contains(b.count) else { return false }
        func digit(_ c: UInt8) -> Bool { c >= 0x30 && c <= 0x39 }
        func upper(_ c: UInt8) -> Bool { c >= 0x41 && c <= 0x5A }
        func hexLower(_ c: UInt8) -> Bool { digit(c) || (c >= 0x61 && c <= 0x66) }
        switch self {
        case .cpf: return b.count == 11 && b.allSatisfy(digit)
        case .cnpj: return b.count == 14 && b[..<12].allSatisfy { digit($0) || upper($0) } && b[12...].allSatisfy(digit)
        case .phone:
            return (14...15).contains(b.count) && b[0] == 0x2B && b[1] == 0x35 && b[2] == 0x35 && b[3] >= 0x31 && b[3] <= 0x39
                && b[3...].allSatisfy(digit)
        case .evp:
            guard b.count == 36 else { return false }
            return b.enumerated().allSatisfy { i, c in [8, 13, 18, 23].contains(i) ? c == 0x2D : hexLower(c) }
        case .email:
            guard let at = b.firstIndex(of: 0x40), b.lastIndex(of: 0x40) == at else { return false }
            let local = b[..<at], domain = b[(at + 1)...]
            guard (1...64).contains(local.count), (1...252).contains(domain.count) else { return false }
            guard local.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E && !upper($0) }) else { return false }
            guard domain.allSatisfy({ digit($0) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2E || $0 == 0x2D }) else { return false }
            let d = String(decoding: domain, as: UTF8.self)
            return d.contains(".") && !d.contains("..") && !".-".contains(d.first!) && !".-".contains(d.last!)
        }
    }

    /// What the confirmation screen shows (decision D2): CPF masked as on a PIX receipt and the random key with its first 8 and
    /// last 4 characters (values the attacker cannot choose); CNPJ and phone whole and formatted; e-mail whole. The hash always
    /// covers the whole key. Nil for a key out of the format.
    public func display(_ key: String) -> String? {
        guard accepts(key) else { return nil }
        let c = Array(key)
        func s(_ from: Int, _ to: Int) -> String { String(c[from..<to]) }
        switch self {
        case .cpf: return "***.\(s(3, 6)).\(s(6, 9))-**"
        case .cnpj: return "\(s(0, 2)).\(s(2, 5)).\(s(5, 8))/\(s(8, 12))-\(s(12, 14))"
        case .phone: return "+55 (\(s(3, 5))) \(s(5, c.count - 4))-\(s(c.count - 4, c.count))"
        case .email: return key
        case .evp: return s(0, 8) + "-****-****-****-********" + s(32, 36)
        }
    }

    /// True when the screen hides part of the key (and says so).
    public var masked: Bool { self == .cpf || self == .evp }
}

/// `pix_key_change`: the new PIX key. `holderName` is the holder the DICT returns for `newKey`, never the user's profile name.
public struct PixKeyChangeSummary: Sendable, Equatable, CustomStringConvertible {
    public let keyType: PixKeyType
    public let newKey: String
    public let holderName: String
    public let holderInstitution: String?

    public init(keyType: PixKeyType, newKey: String, holderName: String, holderInstitution: String? = nil) {
        self.keyType = keyType
        self.newKey = newKey
        self.holderName = holderName
        self.holderInstitution = holderInstitution
    }

    public func normalized() -> PixKeyChangeSummary? {
        guard keyType.accepts(newKey), let name = TransactionSummary.text(holderName, max: OperationSummary.maxTextLength) else { return nil }
        var institution: String?
        if let raw = holderInstitution {
            guard let value = TransactionSummary.text(raw, max: OperationSummary.maxTextLength) else { return nil }
            institution = value
        }
        return PixKeyChangeSummary(keyType: keyType, newKey: newKey, holderName: name, holderInstitution: institution)
    }

    public var description: String { "PixKeyChangeSummary(<redacted>)" }
}

/// `operation_approval`: an operation that changes state without an amount. `action` is signed (`^[a-z][a-z0-9_]{0,63}$`); its
/// label on the screen comes from `ConfirmationTexts.actionLabels` and is not signed.
public struct OperationApprovalSummary: Sendable, Equatable, CustomStringConvertible {
    public let action: String
    public let subject: String
    public let reference: String?
    public let counterpartyName: String?

    public init(action: String, subject: String, reference: String? = nil, counterpartyName: String? = nil) {
        self.action = action
        self.subject = subject
        self.reference = reference
        self.counterpartyName = counterpartyName
    }

    public func normalized() -> OperationApprovalSummary? {
        let a = Array(action.utf8)
        guard (1...64).contains(a.count), a[0] >= 0x61, a[0] <= 0x7A,
              a.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x5F }) else { return nil }
        guard let text = TransactionSummary.text(subject, max: OperationSummary.maxTextLength) else { return nil }
        if let r = reference {
            let rb = Array(r.utf8)
            guard (1...64).contains(rb.count), rb.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else { return nil }
        }
        var counterparty: String?
        if let raw = counterpartyName {
            guard let value = TransactionSummary.text(raw, max: OperationSummary.maxTextLength) else { return nil }
            counterparty = value
        }
        return OperationApprovalSummary(action: action, subject: text, reference: reference, counterpartyName: counterparty)
    }

    public var description: String { "OperationApprovalSummary(<redacted>)" }
}
