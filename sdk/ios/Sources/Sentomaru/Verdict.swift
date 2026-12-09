import Foundation

/// What the app does next.
public enum SentomaruOutcome: String, Sendable {
    case allow, challenge, stepUp, rebind, reenroll, retryLater, block, unsupported, update
}

/// One reading of every Sentomaru answer: the HTTP answer of the gate or the stable error code of this SDK.
/// Only the server answer decides: local signals and rules in observe mode never change the outcome.
/// No retry, navigation or UI here. `type` names the text and the reason (nil on `allow`); `retry` is the recommended action.
public struct SentomaruVerdict: Equatable, Sendable {
    public let outcome: SentomaruOutcome
    public let type: String?
    public let retry: String
    public let refusal: SentomaruRefusal?

    /// The default text, or nil when allowed. The app may replace it per `type`.
    public func message(locale: String = "pt-BR", overrides: [String: String] = [:]) -> String? {
        guard let type else { return nil }
        let read = refusal ?? SentomaruRefusal(type: type, retry: retry, httpStatus: 0, serverCode: nil, challengeKind: nil, retryAfterSeconds: nil, suspendedUntil: nil)
        return read.message(locale: locale, overrides: overrides)
    }

    /// Nil when the response says nothing about Sentomaru: the app's own error.
    public static func fromResponse(statusCode: Int, body: Data?, route: String? = nil, retryAfterHeader: String? = nil, presenceExpected: Bool = false) -> SentomaruVerdict? {
        if statusCode < 400 { return SentomaruVerdict(outcome: .allow, type: nil, retry: "none", refusal: nil) }
        guard let read = SentomaruRefusal.fromResponse(statusCode: statusCode, body: body, route: route, retryAfterHeader: retryAfterHeader, presenceExpected: presenceExpected) else { return nil }
        let outcome = SentomaruRefusalTable.outcomes[read.type].flatMap(SentomaruOutcome.init(rawValue:)) ?? .block
        return SentomaruVerdict(outcome: outcome, type: read.type, retry: read.retry, refusal: read)
    }

    /// For a failed enrollment, renewal or signature: `code` is the stable code (`ServerRejected:SUSPENDED`).
    /// Nil for a cancel or a mistake of the app; a code this version does not know blocks without retry.
    public static func fromErrorCode(_ code: String) -> SentomaruVerdict? {
        let table = SentomaruRefusalTable.localCodes
        let base = String(code.prefix { $0 != ":" })
        var hit: (outcome: String, type: String) = ("block", "unknown")
        if let known = table[code] ?? table[base] {
            guard let value = known else { return nil }
            hit = value
        }
        return SentomaruVerdict(outcome: SentomaruOutcome(rawValue: hit.outcome) ?? .block, type: hit.type,
                                retry: SentomaruRefusalTable.retry[hit.type] ?? "none", refusal: nil)
    }
}
