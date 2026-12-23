import Foundation

// w220-18 (reattestation contract v1, version 1.1; server migration 0329): the iOS reattestation. The
// installation's App Attest key signs an assertion over the server's single-use challenge; the server checks it with
// the credential recorded at enrollment and the SAME counter the session renewal advances, so the client runs it
// inside its serialization (never at the same time as a renewal). Off unless the scope's operator turned it on
// (`403 reattestation-disabled` comes back as `.refused`).
//
// What a `.completed` result with `passed` says: this installation's App Attest key signed the server's challenge for
// this App ID now. It says nothing about the device's integrity (jailbreak) nor about the bytes running.

/// The consumer route's answer, as the consumer forwarded it: HTTP status, body and `Retry-After` in seconds.
public struct ReattestationAnswer: Sendable, Equatable {
    public let status: Int
    public let body: Data
    public let retryAfterSeconds: Int?

    public init(status: Int, body: Data, retryAfterSeconds: Int? = nil) {
        self.status = status
        self.body = body
        self.retryAfterSeconds = retryAfterSeconds
    }
}

/// The 200 of `POST …/reattestations` for an iOS installation (`hardwareStatus` `device_attested` when the assertion
/// passed; `unknown`/`untrusted` with the refusal reason otherwise: a recorded result, not an error).
public struct ReattestationResult: Sendable, Equatable {
    public let installationId: String
    public let challengeId: String
    public let reattestedAt: String
    public let hardwareStatus: String
    public let attestationStatus: String
    public let attestationReason: String?
    public let replayed: Bool
    /// The advisory evaluations the server adds to the 200 (D-04a build match, D-13a app identity); nil when the answer
    /// did not carry them. Never an authorization.
    public let buildMatchState: String?
    public let buildMatchReason: String?
    public let appIdentityState: String?
    public let appIdentityReason: String?

    /// The server's word for a verified assertion over the challenge (`app_assertion`).
    public var passed: Bool { hardwareStatus == "device_attested" && attestationStatus == "verified" && attestationReason == "app_assertion" }
}

/// Why a reattestation did not happen now (nothing to fix in the app; try again later).
public enum ReattestationWait: String, Sendable, Equatable {
    /// 429: the scope's minimum interval, the 4-challenges-a-day ceiling or a budget.
    case RATE_LIMITED
    /// The consumer route could not be reached, `409 replay` or `503`.
    case UNAVAILABLE
}

public enum ReattestationOutcome: Sendable, Equatable {
    case completed(ReattestationResult)
    case notNow(ReattestationWait, retryAfterSeconds: Int?)
    /// The server's code (`reattestation-disabled`, `reattestation-unsupported`, `session-expired`, …) or
    /// `unexpected-answer`.
    case refused(code: String, status: Int)
}

extension AppAttestBinding {
    /// w220-18 reattestation `clientData` (UTF-8): `"sentomaru-app-reattest-v1\n" ‖ challengeId (lowercase) ‖ "\n" ‖
    /// base64url-without-padding(challenge bytes) ‖ "\n" ‖ base64url-without-padding(SHA-256(SPKI))`. Its own prefix:
    /// a renewal assertion never counts as a reattestation.
    public static func reattestClientData(challengeId: String, challenge: Data, spki: Data) -> Data {
        Data(("sentomaru-app-reattest-v1\n" + challengeId.lowercased() + "\n" + Hashing.base64URLNoPadding(challenge) + "\n" +
            Hashing.base64URLNoPadding(Hashing.sha256(spki))).utf8)
    }

    public static func reattestClientDataHash(challengeId: String, challenge: Data, spki: Data) -> Data {
        Hashing.sha256(reattestClientData(challengeId: challengeId, challenge: challenge, spki: spki))
    }

    /// The submission body: exactly `{"challengeId":"…","appAssertion":"<standard base64 with padding>"}`.
    public static func reattestationBody(challengeId: String, assertion: Data) -> Data {
        Data(("{\"challengeId\":\"" + challengeId.lowercased() + "\",\"appAssertion\":\"" + assertion.base64EncodedString() + "\"}").utf8)
    }
}

enum ReattestationParsing {
    static let maxAnswer = 4096

    struct Challenge {
        let id: String
        let bytes: Data
    }

    static func code(_ answer: ReattestationAnswer) -> String {
        guard answer.body.count <= maxAnswer,
              let object = try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any],
              let code = object["code"] as? String, !code.isEmpty, code.count <= 64 else { return "unexpected-answer" }
        return code
    }

    static func challenge(_ answer: ReattestationAnswer) -> Challenge? {
        guard answer.body.count <= maxAnswer,
              let object = try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any],
              let id = object["challengeId"] as? String, UUID(uuidString: id) != nil, id == id.lowercased(),
              let text = object["attestationChallenge"] as? String,
              let bytes = CanonicalBase64.decode(text), bytes.count == 32 else { return nil }
        return Challenge(id: id, bytes: bytes)
    }

    static func result(_ answer: ReattestationAnswer) -> ReattestationResult? {
        guard answer.body.count <= maxAnswer,
              let object = try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any],
              let installationId = object["installationId"] as? String, let challengeId = object["challengeId"] as? String,
              let at = object["reattestedAt"] as? String, let hardware = object["hardwareStatus"] as? String,
              let attestation = object["attestationStatus"] as? String, let replayed = object["replayed"] as? Bool else { return nil }
        return ReattestationResult(installationId: installationId, challengeId: challengeId, reattestedAt: at,
                                   hardwareStatus: hardware, attestationStatus: attestation,
                                   attestationReason: object["attestationReason"] as? String, replayed: replayed,
                                   buildMatchState: object["buildMatchState"] as? String,
                                   buildMatchReason: object["buildMatchReason"] as? String,
                                   appIdentityState: object["appIdentityState"] as? String,
                                   appIdentityReason: object["appIdentityReason"] as? String)
    }
}
