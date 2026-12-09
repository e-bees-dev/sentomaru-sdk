import Foundation

/// #638: what a refusal of the mobile gate means (contract gate-refusals-v1). Classifier and texts only: no
/// retry and no UI here. Never carries a policy reason code or the raw body.
/// `type` and `retry` are the closed names of the contract (`suspended`, `policyDenied`, …; `reattest_once`, …).
public struct SentomaruRefusal: Equatable, Sendable {
    public let type: String
    public let retry: String
    public let httpStatus: Int
    public let serverCode: String?
    public let challengeKind: String?
    public let retryAfterSeconds: Int?
    public let suspendedUntil: String?

    /// `SM-H<status>`, or `SM-CLK` for a wrong device clock.
    public var supportCode: String { type == "txClockSkew" ? "SM-CLK" : "SM-H\(httpStatus)" }

    /// The default text: pt-BR for `pt*`, English otherwise; a non-blank entry of `overrides` for `type` replaces it.
    public func message(locale: String = "pt-BR", overrides: [String: String] = [:]) -> String {
        if let own = overrides[type], !own.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return own }
        let texts = locale.lowercased().hasPrefix("pt") ? SentomaruRefusalTable.textsPt : SentomaruRefusalTable.textsEn
        let byKind = type == "challenge" ? challengeKind.flatMap { texts["challenge:\($0)"] } : nil
        return byKind ?? texts[type] ?? ""
    }

    private static func matches(_ value: String, _ pattern: String) -> Bool {
        value.range(of: "\\A(?:\(pattern))\\z", options: .regularExpression) != nil
    }

    /// Nil when the response is not a refusal (status below 400, or no code and a status that means nothing alone).
    /// A challenge with kind `presence_signature` (#641, contract v1.25) is `presenceRequired`. `presenceExpected`: the operation needs a
    /// presence signature and went without one; a challenge with no kind is then also `presenceRequired` (server older than v1.25).
    /// An unknown code is `unknown`; this never throws.
    public static func fromResponse(statusCode: Int, body: Data?, route: String? = nil, retryAfterHeader: String? = nil, presenceExpected: Bool = false) -> SentomaruRefusal? {
        guard statusCode >= 400 else { return nil }
        let object = body.flatMap { $0.count <= 8192 ? (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] : nil } ?? [:]
        let header = retryAfterHeader.flatMap { Int($0) }
        let wait = (header ?? object["retryAfterSeconds"] as? Int).flatMap { (0...86400).contains($0) ? $0 : nil }
        func make(_ type: String, _ retry: String, _ serverCode: String?, _ kind: String?) -> SentomaruRefusal {
            SentomaruRefusal(type: type, retry: retry, httpStatus: statusCode, serverCode: serverCode, challengeKind: kind,
                             retryAfterSeconds: wait, suspendedUntil: object["suspendedUntil"] as? String)
        }
        func retryOf(_ type: String) -> String { SentomaruRefusalTable.retry[type] ?? "none" }
        guard let raw = (object["code"] ?? object["error"]) as? String, !raw.isEmpty else {
            return SentomaruRefusalTable.statusOnly[String(statusCode)].map { make($0, retryOf($0), nil, nil) }
        }
        var path = route.map { String($0.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0]).lowercased() }
        while path?.hasSuffix("/") == true { path?.removeLast() }
        var type = SentomaruRefusalTable.routeRules.first { $0.code == raw && path?.hasSuffix($0.routeSuffix) == true }?.type
            ?? SentomaruRefusalTable.codes[raw]
        var serverCode: String? = matches(raw, "[A-Za-z][A-Za-z0-9_-]{1,63}") ? raw : nil
        if type == nil, statusCode == 403, matches(raw, "[A-Z][A-Z0-9_]{2,63}") {
            type = SentomaruRefusalTable.reasonPrefixes.first { raw.hasPrefix($0.key) }?.value ?? "policyDenied"
            serverCode = "policy-denied"
        }
        var result = type ?? "unknown"
        var retry = retryOf(result)
        var challenge: String?
        if raw == "challenge-required" {
            challenge = (object["challengeKind"] as? String).flatMap { matches($0, "[a-z0-9_]{1,32}") ? $0 : nil }
            if challenge == "step_up" {
                result = "stepUpRequired"
                retry = retryOf(result)
            } else if challenge == "app_update" {
                result = "updateRequired"
                retry = retryOf(result)
            } else if challenge == "presence_signature" || (challenge == nil && presenceExpected) {
                result = "presenceRequired"
                retry = retryOf(result)
            } else {
                retry = challenge.flatMap { SentomaruRefusalTable.challengeRetry[$0] } ?? retry
            }
        }
        return make(result, retry, serverCode, challenge)
    }
}
