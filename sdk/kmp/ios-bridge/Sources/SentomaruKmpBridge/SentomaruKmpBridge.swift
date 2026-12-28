import Foundation
import Sentomaru
import SentomaruHybridCore

/// Domain of every `NSError` this facade returns. `localizedDescription` is the STABLE code of the SDK
/// (`NotEnrolled`, `Unsupported:APP_ATTEST`, `InvalidRequest:PARAMS`, ...) or of this layer (`NotInitialized`,
/// `ConfigurationError`, `ChannelError`); never a server body or a request value.
public let sentomaruKmpErrorDomain = "SentomaruKmp"

@objc(SentomaruKmpGrant)
public final class SentomaruKmpGrant: NSObject, Sendable {
    @objc public let installationId: String
    @objc public let keyId: String
    @objc public let sessionId: String
    @objc public let hardwareStatus: String
    @objc public let attestationStatus: String
    init(installationId: String, keyId: String, sessionId: String, hardwareStatus: String, attestationStatus: String) {
        self.installationId = installationId; self.keyId = keyId; self.sessionId = sessionId
        self.hardwareStatus = hardwareStatus; self.attestationStatus = attestationStatus
    }
}

@objc(SentomaruKmpSignal)
public final class SentomaruKmpSignal: NSObject, Sendable {
    @objc public let capabilityId: String
    @objc public let version: String
    @objc public let state: String
    @objc public let source: String
    @objc public let observedAt: String
    @objc public let data: [String: String]
    init(capabilityId: String, version: String, state: String, source: String, observedAt: String, data: [String: String]) {
        self.capabilityId = capabilityId; self.version = version; self.state = state; self.source = source
        self.observedAt = observedAt; self.data = data
    }
}

@objc(SentomaruKmpSnapshot)
public final class SentomaruKmpSnapshot: NSObject, Sendable {
    @objc public let collectedAt: String
    @objc public let durationMs: Int64
    @objc public let observations: [SentomaruKmpSignal]
    init(collectedAt: String, durationMs: Int64, observations: [SentomaruKmpSignal]) {
        self.collectedAt = collectedAt; self.durationMs = durationMs; self.observations = observations
    }
}

/// w220-18: what `reattest`/`reattestIfDue` answer (the contract's `reattestationReply`, typed). `outcome` is `completed`, `notNow` or
/// `refused`; only the members of that outcome are set (the others are nil, 0 or false). A `completed` is the server's record that
/// this installation's App Attest key signed its challenge now, never a verdict on the device.
@objc(SentomaruKmpReattestation)
public final class SentomaruKmpReattestation: NSObject, Sendable {
    @objc public let outcome: String
    @objc public let installationId: String?
    @objc public let challengeId: String?
    @objc public let reattestedAt: String?
    @objc public let hardwareStatus: String?
    @objc public let attestationStatus: String?
    @objc public let attestationReason: String?
    @objc public let buildMatchState: String?
    @objc public let buildMatchReason: String?
    @objc public let appIdentityState: String?
    @objc public let appIdentityReason: String?
    @objc public let replayed: Bool
    /// `notNow`: `RATE_LIMITED` or `UNAVAILABLE`, and the wait the server asked for (0 = none given).
    @objc public let reason: String?
    @objc public let retryAfterMs: Int64
    /// `refused`: the server's JSON `code` and the HTTP status.
    @objc public let code: String?
    @objc public let status: Int
    init(outcome: String, result: [String: Any] = [:], reason: String? = nil, retryAfterMs: Int64 = 0, code: String? = nil, status: Int = 0) {
        func text(_ key: String) -> String? { result[key] as? String }
        self.outcome = outcome
        installationId = text("installationId"); challengeId = text("challengeId"); reattestedAt = text("reattestedAt")
        hardwareStatus = text("hardwareStatus"); attestationStatus = text("attestationStatus"); attestationReason = text("attestationReason")
        buildMatchState = text("buildMatchState"); buildMatchReason = text("buildMatchReason")
        appIdentityState = text("appIdentityState"); appIdentityReason = text("appIdentityReason")
        replayed = result["replayed"] as? Bool ?? false
        self.reason = reason; self.retryAfterMs = retryAfterMs; self.code = code; self.status = status
    }
}

/// Objective-C facade over `SentomaruHybridBridge`, for the Kotlin/Native module. One instance per client; calls run in the
/// order they arrive (the bridge's serial queue). Adds no method, default or retry (hybrid-bridge-v1).
@objc(SentomaruKmpBridge)
public final class SentomaruKmpBridge: NSObject, @unchecked Sendable {
    private let bridge: SentomaruHybridBridge

    /// Production wiring: Secure Enclave keys, data protection Keychain, App Attest, URLSession transport.
    @objc public override init() { self.bridge = SentomaruHybridBridge() }

    /// Swift-only seam (invisible to Objective-C): tests build the bridge with software keys and a fake server.
    public init(bridge: SentomaruHybridBridge) { self.bridge = bridge }

    // MARK: - Calls

    @objc public func initialize(organization: String, app: String, environment: String, allowedHosts: [String],
                                 enrollmentUrl: String, rotationGracePeriodDays: Int, renewalUrl: String?,
                                 declaredEnforce: Bool, declaredInstallationResponse: Bool,
                                 completion: @escaping @Sendable (NSError?) -> Void) {
        var args: [String: Any] = ["organization": organization, "app": app, "environment": environment,
                                   "allowedHosts": allowedHosts, "enrollmentUrl": enrollmentUrl,
                                   "rotationGracePeriodDays": rotationGracePeriodDays,
                                   "declaredEnforce": declaredEnforce, "declaredInstallationResponse": declaredInstallationResponse,
                                   // Plano 43, lacuna 8: the KMP layer names itself in `sdkModes.sdk` (`sentomaru_ios+kmp`).
                                   "sdkWrapper": "kmp"]
        if let renewalUrl { args["renewalUrl"] = renewalUrl }
        call("initialize", args) { reply in completion(Self.error(reply)) }
    }

    /// w220-18: `initialize` with the optional reattestation routes (`https`, hosts inside `allowedHosts`; both or none, else
    /// `ConfigurationError`). `reattestationMinIntervalSeconds` is checked (positive integer or nil) and not used on iOS.
    @objc public func initialize(organization: String, app: String, environment: String, allowedHosts: [String],
                                 enrollmentUrl: String, rotationGracePeriodDays: Int, renewalUrl: String?,
                                 declaredEnforce: Bool, declaredInstallationResponse: Bool,
                                 reattestationChallengeUrl: String?, reattestationSubmitUrl: String?,
                                 reattestationMinIntervalSeconds: NSNumber?,
                                 completion: @escaping @Sendable (NSError?) -> Void) {
        var args: [String: Any] = ["organization": organization, "app": app, "environment": environment,
                                   "allowedHosts": allowedHosts, "enrollmentUrl": enrollmentUrl,
                                   "rotationGracePeriodDays": rotationGracePeriodDays,
                                   "declaredEnforce": declaredEnforce, "declaredInstallationResponse": declaredInstallationResponse,
                                   "sdkWrapper": "kmp"]
        if let renewalUrl { args["renewalUrl"] = renewalUrl }
        if let reattestationChallengeUrl { args["reattestationChallengeUrl"] = reattestationChallengeUrl }
        if let reattestationSubmitUrl { args["reattestationSubmitUrl"] = reattestationSubmitUrl }
        if let reattestationMinIntervalSeconds { args["reattestationMinIntervalSeconds"] = reattestationMinIntervalSeconds }
        call("initialize", args) { reply in completion(Self.error(reply)) }
    }

    /// w220-18: true once `initialize` gave the routes (the iOS SDK keeps no local wait); `InvalidRequest:PARAMS` without them.
    @objc public func reattestationDue(completion: @escaping @Sendable (Bool, NSError?) -> Void) {
        call("reattestationDue", nil) { reply in completion(reply.value as? Bool ?? false, Self.error(reply)) }
    }

    /// w220-18: the App Attest reattestation (contract `reattestation-v1` 1.1). Same flow as `reattest` on iOS.
    @objc public func reattestIfDue(completion: @escaping @Sendable (SentomaruKmpReattestation?, NSError?) -> Void) {
        reattestCall("reattestIfDue", completion)
    }

    @objc public func reattest(completion: @escaping @Sendable (SentomaruKmpReattestation?, NSError?) -> Void) {
        reattestCall("reattest", completion)
    }

    private func reattestCall(_ method: String, _ completion: @escaping @Sendable (SentomaruKmpReattestation?, NSError?) -> Void) {
        call(method, nil) { reply in
            if let failure = Self.error(reply) { return completion(nil, failure) }
            guard let value = Self.reattestation(reply.value) else { return completion(nil, Self.nsError(SentomaruHybridBridge.channelError)) }
            completion(value, nil)
        }
    }

    @objc public func state(completion: @escaping @Sendable (String?, NSError?) -> Void) {
        call("state", nil) { reply in completion(reply.value as? String, Self.error(reply)) }
    }

    @objc public func enroll(challengeId: String, token: String, attestationChallenge: Data, expiresAtEpochMs: Int64,
                             requiresHardware: Bool, completion: @escaping @Sendable (SentomaruKmpGrant?, NSError?) -> Void) {
        grantCall("enroll", challengeId, token, attestationChallenge, expiresAtEpochMs, requiresHardware, completion)
    }

    @objc public func rotate(challengeId: String, token: String, attestationChallenge: Data, expiresAtEpochMs: Int64,
                             requiresHardware: Bool, completion: @escaping @Sendable (SentomaruKmpGrant?, NSError?) -> Void) {
        grantCall("rotate", challengeId, token, attestationChallenge, expiresAtEpochMs, requiresHardware, completion)
    }

    @objc public func sign(method: String, targetUri: String, operation: String, body: Data?, optionalHeaders: [String: String],
                           completion: @escaping @Sendable ([String: String]?, NSError?) -> Void) {
        var args: [String: Any] = ["method": method, "targetUri": targetUri, "operation": operation, "optional": optionalHeaders]
        if let body { args["body"] = body }
        call("sign", args) { reply in completion(reply.value as? [String: String], Self.error(reply)) }
    }

    @objc public func renewSession(expectedSessionId: String?, completion: @escaping @Sendable (String?, NSError?) -> Void) {
        call("renewSession", expectedSessionId.map { ["expectedSessionId": $0] }) { reply in completion(reply.value as? String, Self.error(reply)) }
    }

    @objc public func sessionId(completion: @escaping @Sendable (String?, NSError?) -> Void) {
        call("sessionId", nil) { reply in completion(reply.value as? String, Self.error(reply)) }
    }

    @objc public func reset(completion: @escaping @Sendable (NSError?) -> Void) {
        call("reset", nil) { reply in completion(Self.error(reply)) }
    }

    @objc public func collectSignals(completion: @escaping @Sendable ([SentomaruKmpSignal]?, NSError?) -> Void) {
        call("collectSignals", nil) { reply in
            if let failure = Self.error(reply) { return completion(nil, failure) }
            // K6 finding 6: a reply that breaks the contract is `ChannelError`, never data with empty fields.
            guard let items = reply.value as? [[String: Any]], let signals = Self.signals(items) else {
                return completion(nil, Self.nsError(SentomaruHybridBridge.channelError))
            }
            completion(signals, nil)
        }
    }

    /// `collectSignalsSnapshot` of hybrid-bridge-v1. On iOS `rasp` and `expectedSignerDigests` only mark the Android-only ids `unsupported`.
    @objc public func collectSignalsSnapshot(rasp: Bool, expectedSignerDigests: [String]?,
                                             completion: @escaping @Sendable (SentomaruKmpSnapshot?, NSError?) -> Void) {
        collectSignalsSnapshot(rasp: rasp, expectedSignerDigests: expectedSignerDigests, session: false, screen: false, completion: completion)
    }

    /// Plano 44: the same with `session` (`call_active`) and `screen` (`screen_shared`, and `screen_capture`, measured since w220-19
    /// once a screen was marked). The Android threat lists (`deviceThreat`) have no iOS counterpart, so this bridge does not take them.
    @objc public func collectSignalsSnapshot(rasp: Bool, expectedSignerDigests: [String]?, session: Bool, screen: Bool,
                                             completion: @escaping @Sendable (SentomaruKmpSnapshot?, NSError?) -> Void) {
        collectSignalsSnapshot(rasp: rasp, expectedSignerDigests: expectedSignerDigests, session: session, screen: screen,
                               nativeHook: false, completion: completion)
    }

    /// w220-19 (catalog 1.25.0): the same with `nativeHook` (`native_hook_indicated`; opt-in, observe only, never a verdict).
    @objc public func collectSignalsSnapshot(rasp: Bool, expectedSignerDigests: [String]?, session: Bool, screen: Bool, nativeHook: Bool,
                                             completion: @escaping @Sendable (SentomaruKmpSnapshot?, NSError?) -> Void) {
        collectSignalsSnapshot(rasp: rasp, expectedSignerDigests: expectedSignerDigests, session: session, screen: screen,
                               nativeHook: nativeHook, virtualized: false, completion: completion)
    }

    /// Plan 44 (F1-6): the same with `virtualized`; iOS answers `app_virtualized` as `unsupported`.
    @objc public func collectSignalsSnapshot(rasp: Bool, expectedSignerDigests: [String]?, session: Bool, screen: Bool, nativeHook: Bool,
                                             virtualized: Bool, completion: @escaping @Sendable (SentomaruKmpSnapshot?, NSError?) -> Void) {
        var args: [String: Any] = ["rasp": rasp, "session": session, "screen": screen]
        if virtualized { args["virtualized"] = true }
        if nativeHook { args["nativeHook"] = true }
        if let expectedSignerDigests { args["expectedSignerDigests"] = expectedSignerDigests }
        call("collectSignalsSnapshot", args) { reply in
            if let failure = Self.error(reply) { return completion(nil, failure) }
            guard let snapshot = Self.snapshot(reply.value) else { return completion(nil, Self.nsError(SentomaruHybridBridge.channelError)) }
            completion(snapshot, nil)
        }
    }

    // MARK: - Mapping

    private func grantCall(_ method: String, _ id: String, _ token: String, _ attestation: Data, _ expires: Int64, _ hardware: Bool,
                           _ completion: @escaping @Sendable (SentomaruKmpGrant?, NSError?) -> Void) {
        let args: [String: Any] = ["challenge": ["id": id, "token": token, "expiresAtEpochMs": expires,
                                                 "attestationChallengeB64": attestation.base64EncodedString()],
                                   "requiresHardware": hardware]
        call(method, args) { reply in
            if let failure = Self.error(reply) { return completion(nil, failure) }
            guard let grant = Self.grant(reply.value) else { return completion(nil, Self.nsError(SentomaruHybridBridge.channelError)) }
            completion(grant, nil)
        }
    }

    // Strict readers (K6 finding 6): every field the contract names must be there with its type, else nil (the caller answers `ChannelError`).
    static func signal(_ item: [String: Any]) -> SentomaruKmpSignal? {
        guard let id = item["capabilityId"] as? String, let version = item["version"] as? String, let state = item["state"] as? String,
              let source = item["source"] as? String, let at = item["observedAt"] as? String, let data = item["data"] as? [String: String]
        else { return nil }
        return SentomaruKmpSignal(capabilityId: id, version: version, state: state, source: source, observedAt: at, data: data)
    }

    static func signals(_ items: [[String: Any]]) -> [SentomaruKmpSignal]? {
        let mapped = items.compactMap(signal)
        return mapped.count == items.count ? mapped : nil
    }

    static func snapshot(_ value: Any?) -> SentomaruKmpSnapshot? {
        guard let value = value as? [String: Any], let collectedAt = value["collectedAt"] as? String,
              let ms = (value["durationMs"] as? NSNumber)?.int64Value, let items = value["observations"] as? [[String: Any]],
              let observations = signals(items) else { return nil }
        return SentomaruKmpSnapshot(collectedAt: collectedAt, durationMs: ms, observations: observations)
    }

    /// Strict: `outcome` and the members of that outcome must be there with their types, else nil (`ChannelError`).
    static func reattestation(_ value: Any?) -> SentomaruKmpReattestation? {
        guard let map = value as? [String: Any], let outcome = map["outcome"] as? String else { return nil }
        switch outcome {
        case "completed":
            guard let result = map["result"] as? [String: Any], result["installationId"] is String, result["challengeId"] is String,
                  result["reattestedAt"] is String, result["hardwareStatus"] is String, result["attestationStatus"] is String,
                  result["replayed"] is Bool else { return nil }
            return SentomaruKmpReattestation(outcome: outcome, result: result)
        case "notNow":
            guard let reason = map["reason"] as? String, let ms = (map["retryAfterMs"] as? NSNumber)?.int64Value, ms >= 0 else { return nil }
            return SentomaruKmpReattestation(outcome: outcome, reason: reason, retryAfterMs: ms)
        case "refused":
            guard let code = map["code"] as? String, !code.isEmpty, let status = (map["status"] as? NSNumber)?.intValue else { return nil }
            return SentomaruKmpReattestation(outcome: outcome, code: code, status: status)
        default: return nil
        }
    }

    static func grant(_ value: Any?) -> SentomaruKmpGrant? {
        guard let v = value as? [String: String], let installation = v["installationId"], let key = v["keyId"], let session = v["sessionId"],
              let hardware = v["hardwareStatus"], let attestation = v["attestationStatus"] else { return nil }
        return SentomaruKmpGrant(installationId: installation, keyId: key, sessionId: session, hardwareStatus: hardware, attestationStatus: attestation)
    }

    private func call(_ method: String, _ args: [String: Any]?, _ done: @escaping @Sendable (BridgeReply) -> Void) {
        // `sendableArgs`: the dictionary holds only Strings, numbers, Data and plain collections, and is not touched again here.
        nonisolated(unsafe) let sendableArgs = args
        bridge.handle(method, sendableArgs, reply: done)
    }

    /// nil on success; else the stable code (a method this bridge does not implement is `ChannelError`, as on Android).
    static func error(_ reply: BridgeReply) -> NSError? {
        switch reply.kind {
        case .success: return nil
        case .failure: return nsError(reply.code ?? SentomaruHybridBridge.channelError)
        case .notImplemented: return nsError(SentomaruHybridBridge.channelError)
        }
    }

    private static func nsError(_ code: String) -> NSError {
        NSError(domain: sentomaruKmpErrorDomain, code: 1, userInfo: [NSLocalizedDescriptionKey: code])
    }
}
