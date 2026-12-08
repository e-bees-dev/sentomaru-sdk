import CryptoKit
import Foundation

/// Plan 44 F4 (the Sentomaru transaction-summary contract, v1): the summary the SDK shows on its confirmation screen and the v3
/// transaction signature covers by hash. The Swift twin of the server's `TransactionSummary`: a closed list of fields, each with a
/// fixed format, and one canonical form (a JSON object, keys in fixed order, no whitespace, UTF-8, text in Unicode NFC with only
/// `"` and `\` escaped). The fields are personal data of the recipient: this type holds them for the call only and never logs,
/// stores or sends them; only the SHA-256 of the canonical bytes leaves the device (in the v3 header).
public struct TransactionSummary: Sendable, Equatable {
    public static let maxNameLength = 140, maxKeyLength = 77, maxInstitutionLength = 140

    public let amount: String
    public let currency: String
    public let recipientName: String
    public let recipientKey: String
    public let recipientInstitution: String?

    /// `amount` with exactly two decimals (`"1250.00"`), `currency` ISO 4217 (`"BRL"`). Nothing is checked here: an invalid
    /// summary has no `canonical()` and the signer refuses it before any prompt.
    public init(amount: String, currency: String, recipientName: String, recipientKey: String, recipientInstitution: String? = nil) {
        self.amount = amount
        self.currency = currency
        self.recipientName = recipientName
        self.recipientKey = recipientKey
        self.recipientInstitution = recipientInstitution
    }

    /// The fields as they are shown (text in NFC), or nil when a field is out of its format.
    public func normalized() -> TransactionSummary? {
        guard Self.isAmount(amount), Self.isCurrency(currency), let name = Self.text(recipientName, max: Self.maxNameLength),
              Self.isKey(recipientKey) else { return nil }
        var institution: String?
        if let raw = recipientInstitution {
            guard let value = Self.text(raw, max: Self.maxInstitutionLength) else { return nil }
            institution = value
        }
        return TransactionSummary(amount: amount, currency: currency, recipientName: name, recipientKey: recipientKey, recipientInstitution: institution)
    }

    /// The canonical bytes, or nil when a field is out of its format.
    public func canonical() -> Data? {
        guard let n = normalized() else { return nil }
        var json = "{" + Self.pair("amount", n.amount) + "," + Self.pair("currency", n.currency) + "," + Self.pair("recipientName", n.recipientName)
            + "," + Self.pair("recipientKey", n.recipientKey)
        if let institution = n.recipientInstitution { json += "," + Self.pair("recipientInstitution", institution) }
        return Data((json + "}").utf8)
    }

    /// SHA-256 of the canonical bytes (what the v3 signature covers), or nil when the summary is invalid.
    public func hash() -> Data? { canonical().map { Data(SHA256.hash(data: $0)) } }

    /// `^(0|[1-9][0-9]{0,11})\.[0-9]{2}$`
    static func isAmount(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard let dot = bytes.firstIndex(of: 0x2E), bytes.count - dot == 3 else { return false }
        let whole = bytes[..<dot], decimals = bytes[(dot + 1)...]
        guard (1...12).contains(whole.count), whole.allSatisfy(isDigit), decimals.allSatisfy(isDigit) else { return false }
        return whole.count == 1 || whole.first != 0x30
    }

    /// `^[A-Z]{3}$`
    static func isCurrency(_ value: String) -> Bool { value.utf8.count == 3 && value.utf8.allSatisfy { $0 >= 0x41 && $0 <= 0x5A } }

    /// 1..77 printable ASCII characters without space.
    static func isKey(_ value: String) -> Bool {
        (1...maxKeyLength).contains(value.utf8.count) && value.utf8.allSatisfy { $0 >= 0x21 && $0 <= 0x7E }
    }

    /// NFC; 1..max code points; no control, format, line or paragraph separator; no leading or trailing space separator.
    /// Unassigned code points are NOT refused: the table depends on each platform's Unicode version (server note, same rule).
    static func text(_ value: String, max: Int) -> String? {
        let normalized = value.precomposedStringWithCanonicalMapping
        let scalars = normalized.unicodeScalars
        guard (1...max).contains(scalars.count) else { return nil }
        for scalar in scalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate: return nil
            default: continue
            }
        }
        guard let first = scalars.first, let last = scalars.last, !isSpace(first), !isSpace(last) else { return nil }
        return normalized
    }

    private static func isSpace(_ scalar: Unicode.Scalar) -> Bool { scalar.properties.generalCategory == .spaceSeparator }
    private static func isDigit(_ b: UInt8) -> Bool { b >= 0x30 && b <= 0x39 }

    private static func pair(_ key: String, _ value: String) -> String {
        "\"" + key + "\":\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}
