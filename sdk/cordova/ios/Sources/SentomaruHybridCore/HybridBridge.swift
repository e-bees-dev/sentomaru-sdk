import Foundation
import Sentomaru
#if canImport(UIKit)
import UIKit
#endif

/// What a channel call answers, without any per-platform type (a thin native module turns it into its own
/// framework's reply/error shape: `RCTPromiseResolveBlock`/`RCTPromiseRejectBlock` on RN, a `CAPPluginCall` on
/// Capacitor, a `CallbackContext` on Cordova). `value` holds only JSON-codec values (String, NSNumber, Bool, arrays,
/// dictionaries, nil) so any of the three can serialize it.
public struct BridgeReply: @unchecked Sendable, Equatable {
    public enum Kind: Equatable { case success, failure, notImplemented }

    public let kind: Kind
    public let value: Any?
    public let code: String?
    public let message: String?
    public let details: String?

    public static func success(_ value: Any?) -> BridgeReply {
        BridgeReply(kind: .success, value: value, code: nil, message: nil, details: nil)
    }
    /// The error `code` and `message`. The message is this bridge's own for its own codes
    /// (`SentomaruHybridBridge.messages`) and the code itself for the SDK's codes, as on Android; never a server body
    /// or a request value.
    public static func failure(_ code: String, details: String? = nil, message: String? = nil) -> BridgeReply {
        BridgeReply(kind: .failure, value: nil, code: code,
                    message: message ?? SentomaruHybridBridge.messages[code] ?? code, details: details)
    }
    public static let notImplemented = BridgeReply(kind: .notImplemented, value: nil, code: nil, message: nil, details: nil)

    /// Kind, code, details and value; the message is checked on its own (tests).
    public static func == (a: BridgeReply, b: BridgeReply) -> Bool {
        a.kind == b.kind && a.code == b.code && a.details == b.details && String(describing: a.value) == String(describing: b.value)
    }
}

/// D-22 (RN/Capacitor/Cordova iOS): the method dispatcher of `contracts/sdk/hybrid-bridge-v1.json` over the Swift SDK
/// of `sdk/ios`, the iOS twin of the Android `sdk/hybrid-core` (`SentomaruBridge.kt`). One instance per native module;
/// each platform's own plugin class (not part of this package) only decodes its framework's call into a method name
/// and a `[String: Any]` map and forwards it to `handle`, then encodes the `BridgeReply` back. `scaffoldInfo` is
/// Flutter-only (contract `flutterOnly`) and not implemented here. `updateMalwareList` (plano 44) is accepted and ignored:
/// iOS has no `known_malware` detector.
///
/// - `initialize`: `SentomaruClient.live(config:)` (Secure Enclave keys, data protection Keychain
///   `ThisDeviceOnly`, `DCAppAttestService`) and `SentomaruTransport` (allowlist, no redirect). `playIntegrityCloudProjectNumber`
///   is ignored (Google only).
/// - `enroll`/`rotate`: App Attest attestation of the Secure Enclave key; `strongBox` ignored; `requiresHardware: true`
///   refused before anything is created (`InvalidRequest:PARAMS`): an App Attest installation is `device_attested`,
///   never `hardware`, so the server would refuse it with 422 anyway and an App Attest key would be spent.
/// - `sign`: renewal first when due (the D-09c assertion; a failure keeps the grant), then the signature.
/// - `renewSession`: `RenewalBackoff` with the failure in details, else `InvalidRequest:PARAMS`.
/// - `reenrollmentReason`: always nil (no iOS equivalent: an App Attest attestation names no app version).
/// - `collectSignals`/`collectSignalsSnapshot`: the SDK's `SignalsCollector`, off the main thread and outside the
///   serial queue (they touch no client state). `rasp` and `expectedSignerDigests` only add the Android-only ids as
///   `unsupported` (no iOS check exists; the digests are never read here).
/// - `initialize` also reads the optional reattestation routes (`reattestationChallengeUrl`, `reattestationSubmitUrl`,
///   `reattestationMinIntervalSeconds`, as on Android: both URLs or none, `https`, host inside `allowedHosts`, the interval a
///   positive integer, else `ConfigurationError`); they join the security lock above.
/// - `reattestIfDue`/`reattest` (w220-18, contract `reattestation-v1` 1.1, App Attest assertion): `SentomaruClient.reattest`
///   with the transport's `reattest`; the reply is Android's `reattestationReply` shape (`completed`/`notNow`/`refused`).
///   Both are the same flow (the iOS SDK keeps no local interval: the server's interval and daily ceiling answer
///   `notNow`/`RATE_LIMITED`); `strongBox` is ignored. `reattestationDue` is true once routes were given. Without routes the
///   calls answer `InvalidRequest:PARAMS` (Android `NOT_CONFIGURED`); local failures are the SDK's codes (`NotEnrolled`,
///   `KeyInvalidated`, `KeyUnavailable`, `Cancelled`). The 200 says this installation's App Attest key signed the server's
///   challenge now; it is no verdict on the device or the running bytes.
/// - `markScreen`/`unmarkScreen` (w220-19): the mark is real (`SentomaruScreenShield`: `secure` blanks the window, and
///   `screen_capture` counts the screenshots with a marked screen in front). `collectSignalsSnapshot` takes the optional
///   `nativeHook` (bool, absent = false): `native_hook_indicated`, an opt-in observe signal (catalog 1.25.0).
/// - `sealedConfigure`/`sealedLoad`/`sealedString` (#840, the reader of #753): the SDK's `SentomaruSealed.Reader` over
///   what `sentomaru seal-ios` wrote into the app bundle (`assets/sentomaru/sealed/`, bound to `CFBundleIdentifier` and the
///   integer `CFBundleVersion`; a bundle without that pair is `not-sealed`). As on the Android hybrid core, `key` of
///   `sealedLoad` is the canonical path (`assets/...`), with no translation; `key` of `sealedString` is the key of the sealed
///   strings file. Same codes (`InvalidArgument`, `not-sealed`, `integrity`, `format-unsupported`, `AssetNotFound`,
///   `ChannelError`). The plain fallback is honoured in a `DEBUG` build of the SDK only.
/// - The contract's `androidExtensions` (w221-4, #833, #840), ported from the Flutter iOS bridge (`SentomaruFlutterBridge`), the
///   reference: `txIsEnrolled`, `txDiscard`, `txKeyCreate`, `txKeyCommit`, `txKeyAbort`, `txSign` and `txConfirmAndSign` over the
///   SDK's `TransactionSigner` (Secure Enclave key `<installationAlias>.tx`, every use behind the system prompt), and
///   `offlineSeal`/`offlineReconcileBody` over the SDK's offline chain. Same closed codes as Android (`Transaction:<CASE>`,
///   `Offline:<CASE>`). Differences from Android, the same as Flutter's: `txKeyCreate` replies the staged key's public key
///   (SPKI DER), not the Android enrollment body, and ignores `challenge` and `strongBox`; `cancelLabel` and the `biometricOnly`
///   of `txSign`/`txConfirmAndSign` are ignored (the class is the key's, set at `txKeyCreate`); the server takes an iOS key as
///   advisory evidence only, never as proof of presence. Without a view controller to present on, `txConfirmAndSign` shows and
///   signs nothing (`Transaction:UNAVAILABLE`). Bytes (`body`, `operationDigest` in; the `txKeyCreate` and `offlineReconcileBody`
///   replies out) are `Data` here; the text entry (`SentomaruTextBridge`) turns them into the contract's canonical Base64.
///
/// Order: every call that reaches the native client runs on one serial queue per bridge, in the order the calls
/// arrived, each to its end before the next starts (the Android single-thread executor). So `sign` does its renewal
/// and its signature with nothing in between. Errors are the SDK's stable codes (`Unsupported:APP_ATTEST`,
/// `Unsupported:SECURE_ENCLAVE`, `ServerRejected:SUSPENDED`, ...); anything else is `ChannelError`.
///
/// Revisor A, rodada 2 (médio A): `allowedHosts`/`enrollmentUrl`/`renewalUrl` come from the channel, i.e. from the
/// JavaScript side; on Capacitor/Cordova that is a WebView page, not necessarily the app's own code. The first
/// `initialize` that actually builds a client locks these three fields for the life of the bridge (see
/// `securityRefusal`/`lockSecurityAfterSuccess`): a later `initialize` may only narrow `allowedHosts` and must
/// repeat `enrollmentUrl`/`renewalUrl` unchanged, or it is refused as `ConfigurationError` before any client is
/// built — otherwise injected page content could call `initialize` again with an attacker host and have the next
/// `enroll`/`sign`/`renewSession` attest, sign and renew against it. Same rule on Android (`InitializeSecurityLock`)
/// and, for whoever writes the .NET MAUI/Xamarin native adapter, `Sentomaru.Hybrid.LockingNativeSentomaru`.
///
/// Revisor A, rodada 2 (baixo E): `detach()` refuses a call not yet started (`isDetached` in `withClient`) and drops
/// the reply of a call still in flight at that moment (`isDetached` again, inside `send`) - but does not and cannot
/// stop a call already past that point from finishing without a cancellation token threaded through
/// `SentomaruClient`/`SentomaruTransport` (out of scope here). `testEnrollInFlightWhenDetachFiresCompletesButItsReplyIsDiscarded`
/// proves exactly this: the in-flight enroll runs to completion, and its reply never reaches the caller.
///
/// Arguments of the wrong type (a body that is not bytes, a non-numeric expiry) are `InvalidRequest:PARAMS` here.
public final class SentomaruHybridBridge: @unchecked Sendable {
    /// The native objects of one `initialize`, replaced together.
    public struct Native: Sendable {
        let client: SentomaruClient
        let enroll: SentomaruClient.EnrollmentSend
        let renew: SentomaruClient.RenewalSend
        /// w220-18: forwards one signed reattestation message (nil = the factory has none; the calls answer
        /// `InvalidRequest:PARAMS`, as an `initialize` without routes does).
        let reattest: SentomaruClient.ReattestationSend?
        public init(client: SentomaruClient, enroll: @escaping SentomaruClient.EnrollmentSend,
                    renew: @escaping SentomaruClient.RenewalSend, reattest: SentomaruClient.ReattestationSend? = nil) {
            self.client = client
            self.enroll = enroll
            self.renew = renew
            self.reattest = reattest
        }
    }

    public typealias Factory = @Sendable (SentomaruConfig) throws -> Native
    public typealias Reply = @Sendable (BridgeReply) -> Void

    public static let notInitialized = "NotInitialized"
    public static let configurationError = "ConfigurationError"
    public static let channelError = "ChannelError"
    public static let renewalBackoff = "RenewalBackoff"
    /// The code of a reattestation call on an `initialize` that gave no routes (Android `NOT_CONFIGURED`).
    public static let notConfigured = "InvalidRequest:PARAMS"
    public static let messages: [String: String] = [
        notInitialized: "Sentomaru native client not initialized",
        configurationError: "Invalid or missing Sentomaru configuration",
        channelError: "Native error",
    ]

    /// Production wiring: one client per scope in the process (the SDK registry) and the URLSession transport.
    public static let live: Factory = { config in
        let client = try SentomaruClient.live(config: config)
        let transport = SentomaruTransport(config: config)
        return Native(client: client, enroll: transport.enroll, renew: transport.renew, reattest: transport.reattest)
    }

    private let factory: Factory
    private let signals: SignalsCollector
    private let transactionKeys: @Sendable () -> TransactionKeys
    private let transactionConfirmation: @Sendable (ConfirmationTexts) async -> ConfirmationScreenPort?
    private let lock = NSLock()
    private var current: Native?
    private var detached = false
    /// Security-relevant fields of the first accepted `initialize` (see the class comment, "Revisor A, rodada 2").
    private struct Security: Equatable {
        let hosts: Set<String>; let enrollmentUrl: String; let renewalUrl: String?; let reattestation: Reattestation?
    }
    private var security: Security?
    /// w220-18: the consumer's two reattestation routes of the `initialize` that built the client (nil = none given).
    /// `minIntervalSeconds` is validated like Android's and not used: the iOS SDK has no local interval, the server's
    /// interval and daily ceiling answer `.notNow(.RATE_LIMITED)`.
    public struct Reattestation: Sendable, Equatable {
        public let challengeUrl: String
        public let submitUrl: String
        public let minIntervalSeconds: Int?
    }
    private var routes: Reattestation?
    /// The tail of the serial queue: each operation waits for the previous one to finish (see the class comment).
    private var tail: Task<Void, Never>?

    /// #840: the bundle the sealed reader opens (the app's; a test passes its own) and the `sealedConfigure` state.
    private let sealedBundle: Bundle
    private var sealedFallback: (allow: Bool, stringsPath: String?) = (false, nil)

    public init(factory: @escaping Factory = SentomaruHybridBridge.live, signals: SignalsCollector = SignalsCollector(),
                sealedBundle: Bundle = .main,
                transactionKeys: @escaping @Sendable () -> TransactionKeys = { SecureEnclaveTransactionKeys() },
                transactionConfirmation: @escaping @Sendable (ConfirmationTexts) async -> ConfirmationScreenPort? = SentomaruHybridBridge.liveConfirmation) {
        self.factory = factory
        self.signals = signals
        self.sealedBundle = sealedBundle
        self.transactionKeys = transactionKeys
        self.transactionConfirmation = transactionConfirmation
    }

    /// The confirmation screen of `txConfirmAndSign`: the payment summary and the profiles without an amount (#833).
    public typealias ConfirmationScreenPort = TransactionConfirming & OperationSummaryConfirming

    /// Production confirmation screen: the SDK's protected screen over the top-most view controller, resolved on the main actor;
    /// nil (no window yet, or a host without UIKit) = `Transaction:UNAVAILABLE`, nothing shown and nothing signed.
    public static let liveConfirmation: @Sendable (ConfirmationTexts) async -> ConfirmationScreenPort? = { texts in
        #if canImport(UIKit)
        await MainActor.run {
            guard let top = SentomaruHybridBridge.topViewController() else { return nil }
            return ProtectedTransactionConfirmation(presenter: top, texts: texts)
        }
        #else
        return nil
        #endif
    }

    #if canImport(UIKit)
    @MainActor
    private static func topViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let scene = scenes.first { $0.activationState == .foregroundActive }
            ?? scenes.first { $0.activationState == .foregroundInactive }
            ?? scenes.first
        guard var top = (scene?.windows.first(where: \.isKeyWindow) ?? scene?.windows.first)?.rootViewController else {
            return nil
        }
        while let presented = top.presentedViewController {
            top = presented
        }
        return top
    }
    #endif

    private var native: Native? { lock.lock(); defer { lock.unlock() }; return current }

    /// The host went away: replies still in flight are dropped and new calls are refused.
    public func detach() {
        lock.lock(); defer { lock.unlock() }
        detached = true
        current = nil
    }

    private func keep(_ built: Native, routes: Reattestation?) {
        lock.lock(); defer { lock.unlock() }
        guard !detached else { return } // an initialize that ends after the detach keeps nothing
        current = built
        self.routes = routes
    }

    private var currentRoutes: Reattestation? { lock.lock(); defer { lock.unlock() }; return routes }

    /// nil = this `config` may proceed (and is locked, if nothing was locked yet); non-nil = the reply to send
    /// instead, without building a client. Locking happens here, before `factory` runs, so a refused call never
    /// spends work (an App Attest key, a network round trip) on an attacker-chosen configuration.
    private func lockSecurity(_ config: SentomaruConfig, _ reattestation: Reattestation?) -> BridgeReply? {
        lock.lock(); defer { lock.unlock() }
        let candidate = Security(hosts: config.allowedHosts, enrollmentUrl: config.enrollmentUrl, renewalUrl: config.renewalUrl,
                                 reattestation: reattestation)
        guard let locked = security else {
            security = candidate
            return nil
        }
        guard candidate.hosts.isSubset(of: locked.hosts), candidate.enrollmentUrl == locked.enrollmentUrl,
              candidate.renewalUrl == locked.renewalUrl,
              candidate.reattestation == locked.reattestation else {
            return .failure(Self.configurationError)
        }
        return nil
    }

    /// Tests only: whether an `initialize` result is kept.
    public var isInitializedForTesting: Bool { native != nil }

    private var isDetached: Bool { lock.lock(); defer { lock.unlock() }; return detached }

    /// Handles one call. `arguments` is the decoded map of the call. It is read synchronously here, so nothing of it
    /// crosses into the task.
    public func handle(_ method: String, _ arguments: [String: Any]?, reply: @escaping Reply) {
        let args = arguments ?? [:]
        let send: Reply = { [weak self] answer in
            guard let self, !self.isDetached else { return }
            reply(answer)
        }
        switch method {
        case "initialize": initialize(args, send)
        case "state": withClient(send) { native in .success(try await native.client.state().rawValue) }
        case "reenrollmentReason": withClient(send) { _ in .success(nil) }
        case "enroll", "rotate":
            // Parsed now (the arguments do not cross into the task); a refusal is answered after NotInitialized, as on Android.
            let parsed = Result { try Self.enrollmentArguments(args) }
            let rotate = method == "rotate"
            withClient(send) { native in
                let parsed = try parsed.get()
                if parsed.1 { throw SentomaruError.invalidRequest(.PARAMS) }
                let grant = rotate ? try await native.client.rotate(parsed.0, send: native.enroll)
                    : try await native.client.enroll(parsed.0, send: native.enroll)
                return .success(Self.grantReply(grant))
            }
        case "sign":
            let parsed = Result { try Self.signArguments(args) }
            withClient(send) { native in
                let request = try parsed.get()
                _ = try? await native.client.renewIfDue(send: native.renew)
                let signed = try await native.client.sign(method: request.method, targetURI: request.targetURI,
                                                          operation: request.operation, body: request.body,
                                                          optional: request.optional)
                return .success(Self.headersReply(signed))
            }
        case "renewSession":
            // LIFE-02: the session of the request the `session-expired` answered (optional): when the grant is another
            // one now nothing is marked or renewed and the call answers `Cancelled`.
            // Present but not a string: refused, as Android does (never silently ignored).
            let rawExpected = args["expectedSessionId"]
            if let rawExpected, !(rawExpected is NSNull), !(rawExpected is String) {
                return send(.failure(SentomaruError.invalidRequest(.PARAMS).code))
            }
            let expectedSessionId = rawExpected as? String
            withClient(send) { native in
                let gate = try await native.client.renewalGate()
                if let refusal = Self.renewalRefusal(gate) { return refusal }
                return .success(try await native.client.renewAfterExpiry(signedSession: expectedSessionId, send: native.renew).sessionId)
            }
        case "reset":
            run(send) { [weak self] in
                guard let native = self?.native else { return .success(nil) }
                try await native.client.reset()
                return .success(nil)
            }
        case "sessionId":
            run(send) { [weak self] in
                guard let native = self?.native else { return .success(nil) }
                return .success(try await native.client.sessionId())
            }
        case "collectSignals":
            let signals = self.signals
            collect(send) { .success(Self.observationsReply(signals.snapshot().observations)) }
        case "markScreen":
            // Plano 44 + w220-19: the id is checked as Android checks it (same refusal on both systems). iOS has none of
            // the detectors the touches feed (overlay, injected_touch), but the mark is real: `secure` (absent = true)
            // blanks the window in screenshots, recordings and the app-switcher thumbnail, and it is what lets
            // `screen_capture` count the screenshots taken with a marked screen in front (`SentomaruScreenShield`).
            guard let id = args["screen"] as? String, id.range(of: "^[a-z_]{1,32}$", options: .regularExpression) != nil else {
                return send(.failure(Self.configurationError))
            }
            let secure: Bool
            switch args["secure"] {
            case nil, is NSNull: secure = true
            case let number as NSNumber where Self.isBool(number): secure = number.boolValue
            default: return send(.failure(SentomaruError.invalidRequest(.PARAMS).code))
            }
            do {
                try SentomaruScreenShield.shared.markScreen(id, secure: secure)
                send(.success(nil))
            } catch {
                send(.failure(SentomaruError.invalidRequest(.PARAMS).code))
            }
        case "unmarkScreen":
            // Android refuses a bad id as ConfigurationError (the same check as `markScreen`).
            guard let id = args["screen"] as? String, id.range(of: "^[a-z_]{1,32}$", options: .regularExpression) != nil else {
                return send(.failure(Self.configurationError))
            }
            SentomaruScreenShield.shared.unmarkScreen(id)
            send(.success(nil))
        case "updateMalwareList":
            // Plano 44: no iOS counterpart (no known_malware detector): accepted and ignored.
            send(.success(nil))
        case "reattestationDue":
            // w220-18: the iOS SDK keeps no local interval (the server's interval and ceiling answer `.notNow`), so with routes
            // given this is always true; without them `InvalidRequest:PARAMS` (Android `NOT_CONFIGURED`).
            run(send) { [weak self] in
                guard let self, !self.isDetached, self.native != nil else { return .failure(Self.notInitialized) }
                guard self.currentRoutes != nil else { return .failure(Self.notConfigured) }
                return .success(true)
            }
        case "reattestIfDue", "reattest":
            // Same flow for both on iOS (no local interval to ignore). `strongBox` is Android only and ignored.
            withClient(send) { [weak self] native in
                guard let routes = self?.currentRoutes, let forward = native.reattest else { return .failure(Self.notConfigured) }
                let outcome = try await native.client.reattest(challengeUrl: routes.challengeUrl, submitUrl: routes.submitUrl, send: forward)
                return .success(Self.reattestationReply(outcome))
            }
        case "collectSignalsSnapshot":
            let signals = self.signals
            guard let rasp = Self.flag(args["rasp"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            let appIntegrity = !(args["expectedSignerDigests"] == nil || args["expectedSignerDigests"] is NSNull)
            // F-08 parity in the hybrids: optional `session` (absent = false) adds `call_active` (CXCallObserver).
            guard let session = Self.flag(args["session"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            // Plano 44: optional `screen` (absent = false) adds screen_capture (UNSUPPORTED) and screen_shared.
            guard let screen = Self.flag(args["screen"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            // w220-19 (catalog 1.25.0): optional `nativeHook` (absent = false) adds `native_hook_indicated`, an opt-in observe
            // signal; the Android layers do not collect it yet and ignore the argument.
            guard let nativeHook = Self.flag(args["nativeHook"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            // Plan 44 (F1-6): `virtualized` asks for `app_virtualized`, which iOS has no API for: "not available", never silence.
            guard let virtualized = Self.flag(args["virtualized"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            // Plano 44 (w226-25): asking for the Android device-threat group (`deviceThreat`, a map) is answered "not
            // available", never with silence or "clean". Its content is not read; a non-map is refused, as on Android.
            let deviceThreat: Bool
            switch args["deviceThreat"] {
            case nil, is NSNull: deviceThreat = false
            case is [AnyHashable: Any]: deviceThreat = true
            default: return send(.failure(Self.configurationError))
            }
            if screen {
                // As the Flutter bridge (D-27): `UIScreen` is read on the main thread only (off it the two screen ids are
                // UNKNOWN/partial). The collection has a 135 ms deadline, so the main thread is held that long at most.
                Task { @MainActor in
                    send(.success(Self.snapshotReply(signals.snapshot(rasp: rasp, appIntegrity: appIntegrity, screen: true, session: session, nativeHook: nativeHook), deviceThreat: deviceThreat, virtualized: virtualized)))
                }
            } else {
                collect(send) { .success(Self.snapshotReply(signals.snapshot(rasp: rasp, appIntegrity: appIntegrity, session: session, nativeHook: nativeHook), deviceThreat: deviceThreat, virtualized: virtualized)) }
            }
        case "txKeyCreate", "txKeyCommit", "txKeyAbort", "txSign", "txConfirmAndSign", "txIsEnrolled", "txDiscard":
            transaction(method, args, send)
        case "offlineSeal", "offlineReconcileBody":
            offline(method, args, send)
        case "sealedConfigure", "sealedLoad", "sealedString":
            sealed(method, args, send)
        default:
            send(.notImplemented)
        }
    }

    /// The transaction key of the installation (`<installationAlias>.tx`). Runs behind the serial queue (it reads the
    /// installation alias): before an enrollment there is no alias and the answer is `NotInitialized`, as Flutter's. `txKeyCreate`
    /// only STAGES a new key; the key that signs is untouched until `txKeyCommit`, which the app calls after the server's `201`.
    private func transaction(_ method: String, _ args: [String: Any], _ send: @escaping Reply) {
        let make = self.transactionKeys
        let makeConfirmation = self.transactionConfirmation
        // Arguments are read before the closure (a dictionary of `Any` is not Sendable).
        let biometricFlag = Self.flag(args["biometricOnly"])
        let biometricOnly = args["biometricOnly"] == nil || args["biometricOnly"] is NSNull ? true : (biometricFlag ?? true)
        let validFlag = biometricFlag != nil
        let operationId = args["operationId"] as? String
        let body = args["body"] as? Data
        let reason: String?
        switch args["reason"] {
        case nil, is NSNull: reason = TransactionSigner.defaultReason
        case let value as String: reason = value
        default: reason = nil
        }
        let parsedConfirm = method == "txConfirmAndSign" ? Result { try Self.confirmAndSignArguments(args) } : nil
        withClient(send) { native in
            guard let alias = try await native.client.installationAlias() else { return .failure(Self.notInitialized) }
            let signer = TransactionSigner(keys: make(), installationAlias: alias)
            do {
                switch method {
                case "txIsEnrolled": return .success(signer.isEnrolled())
                case "txDiscard": signer.discard(); return .success(nil)
                case "txKeyCreate":
                    guard validFlag else { throw SentomaruError.invalidRequest(.PARAMS) }
                    return .success(try signer.stageKey(biometricOnly: biometricOnly))
                case "txKeyCommit": try signer.commitKey(); return .success(nil)
                case "txKeyAbort": signer.abortKey(); return .success(nil)
                case "txConfirmAndSign":
                    let request = try parsedConfirm!.get()
                    guard let confirmation = await makeConfirmation(request.texts) else { throw TransactionError.unavailable }
                    switch request.summary {
                    case .payment(let summary):
                        return .success(try await signer.confirmAndSign(operationId: request.operationId, body: request.body, summary: summary,
                                                                        confirmation: confirmation, reason: request.reason))
                    case .operation(let summary):
                        return .success(try await signer.confirmAndSign(operationId: request.operationId, body: request.body, summary: summary,
                                                                        confirmation: confirmation, reason: request.reason))
                    }
                default:
                    guard let operationId, let body, let reason else { throw SentomaruError.invalidRequest(.PARAMS) }
                    return .success(try await signer.sign(operationId: operationId, body: body, reason: reason))
                }
            } catch let error as TransactionError {
                return .failure("Transaction:" + Self.transactionCode(error))
            }
        }
    }

    /// The summary the layer sent: the payment one (no `kind`) or a profile without an amount (#833, `kind` first).
    public enum ShownSummary: Sendable {
        case payment(TransactionSummary)
        case operation(OperationSummary)
    }

    public struct ConfirmAndSignArguments: Sendable {
        public let operationId: String
        public let body: Data
        public let summary: ShownSummary
        public let texts: ConfirmationTexts
        public let reason: String
    }

    /// `txConfirmAndSign` arguments, read on the caller's thread (the Flutter iOS parser, the reference): a summary without
    /// `kind` is the payment one; `pix_key_change` and `operation_approval` the profiles without an amount; any other text
    /// `kind` or a key type outside the DICT names is `Transaction:INVALID_SUMMARY` (nothing shown); a missing or mistyped
    /// argument, an unknown caption or a blank one is `InvalidRequest:PARAMS`.
    public static func confirmAndSignArguments(_ args: [String: Any]) throws -> ConfirmAndSignArguments {
        guard let operationId = args["operationId"] as? String,
              let body = args["body"] as? Data,
              let summaryMap = args["summary"] as? [String: Any]
        else { throw SentomaruError.invalidRequest(.PARAMS) }

        func required(_ key: String) throws -> String {
            guard let value = summaryMap[key] as? String else { throw SentomaruError.invalidRequest(.PARAMS) }
            return value
        }
        func optional(_ key: String) throws -> String? {
            switch summaryMap[key] {
            case nil, is NSNull: return nil
            case let value as String: return value
            default: throw SentomaruError.invalidRequest(.PARAMS)
            }
        }

        // A member outside the profile's list is refused before anything is shown (operation-summary-v1, `refusedSummaries`): it
        // would be neither shown nor covered by the hash, so the app must not believe it was confirmed.
        func only(_ allowed: Set<String>) throws {
            guard Set(summaryMap.keys).isSubset(of: allowed) else { throw TransactionError.invalidSummary }
        }

        let summary: ShownSummary
        switch summaryMap["kind"] {
        case nil, is NSNull:
            let payment = TransactionSummary(
                amount: try required("amount"), currency: try required("currency"), recipientName: try required("recipientName"),
                recipientKey: try required("recipientKey"), recipientInstitution: try optional("recipientInstitution"))
            try only(["kind", "amount", "currency", "recipientName", "recipientKey", "recipientInstitution"])
            summary = .payment(payment)
        case OperationSummary.pixKeyChangeKind as String:
            let rawType = try required("keyType"), newKey = try required("newKey"), holderName = try required("holderName")
            let holderInstitution = try optional("holderInstitution")
            try only(["kind", "keyType", "newKey", "holderName", "holderInstitution"])
            guard let keyType = PixKeyType(rawValue: rawType) else { throw TransactionError.invalidSummary }
            summary = .operation(.pixKeyChange(PixKeyChangeSummary(keyType: keyType, newKey: newKey, holderName: holderName,
                                                                   holderInstitution: holderInstitution)))
        case OperationSummary.operationApprovalKind as String:
            let action = try required("action"), subject = try required("subject")
            let reference = try optional("reference"), counterpartyName = try optional("counterpartyName")
            try only(["kind", "action", "subject", "reference", "counterpartyName"])
            summary = .operation(.operationApproval(OperationApprovalSummary(
                action: action, subject: subject, reference: reference, counterpartyName: counterpartyName)))
        case is String:
            throw TransactionError.invalidSummary
        default:
            throw SentomaruError.invalidRequest(.PARAMS)
        }

        var texts = ConfirmationTexts()
        switch args["texts"] {
        case nil, is NSNull: break
        case let rawTexts as [String: Any]:
            for (key, rawValue) in rawTexts {
                if key == "keyTypeLabels" || key == "actionLabels" {
                    guard let labels = rawValue as? [String: Any] else { throw SentomaruError.invalidRequest(.PARAMS) }
                    var copy: [String: String] = [:]
                    for (code, rawLabel) in labels {
                        guard let label = rawLabel as? String, !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        else { throw SentomaruError.invalidRequest(.PARAMS) }
                        copy[code] = label
                    }
                    if key == "actionLabels" {
                        texts.actionLabels = copy
                    } else {
                        // A label replaces only its own type's default; one for an unknown type is ignored.
                        for (code, label) in copy { if let type = PixKeyType(rawValue: code) { texts.keyTypeLabels[type] = label } }
                    }
                    continue
                }
                guard let value = rawValue as? String, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                else { throw SentomaruError.invalidRequest(.PARAMS) }
                switch key {
                case "title": texts.title = value
                case "amount": texts.amount = value
                case "recipient": texts.recipient = value
                case "key": texts.key = value
                case "institution": texts.institution = value
                case "confirm": texts.confirm = value
                case "cancel": texts.cancel = value
                case "captured": texts.captured = value
                case "pixKeyTitle": texts.pixKeyTitle = value
                case "keyType": texts.keyType = value
                case "newKey": texts.newKey = value
                case "holder": texts.holder = value
                case "maskedKeyNote": texts.maskedKeyNote = value
                case "approvalTitle": texts.approvalTitle = value
                case "action": texts.action = value
                case "subject": texts.subject = value
                case "reference": texts.reference = value
                case "counterparty": texts.counterparty = value
                default: throw SentomaruError.invalidRequest(.PARAMS)
                }
            }
        default: throw SentomaruError.invalidRequest(.PARAMS)
        }

        let reason: String
        switch args["reason"] {
        case nil, is NSNull: reason = TransactionSigner.defaultReason
        case let value as String: reason = value
        default: throw SentomaruError.invalidRequest(.PARAMS)
        }
        return ConfirmAndSignArguments(operationId: operationId, body: body, summary: summary, texts: texts, reason: reason)
    }

    /// `offlineSeal` seals one operation under the permit (the text of the `201` of `offline-permits`, as received) and replies
    /// the seal as the map of a reconciliation item; `offlineReconcileBody` builds the strict JSON body (bytes) from the permit
    /// and the seals, which the app then signs with the normal `sign` (operation `offline_reconcile`). The permit request is the
    /// normal `sign` too (operation `offline_permit`, empty body). An `OfflineError` is the closed code `Offline:<CASE>`.
    private func offline(_ method: String, _ args: [String: Any], _ send: @escaping Reply) {
        let permitJson = args["permit"] as? Data ?? (args["permit"] as? String).map { Data($0.utf8) }
        let digest = args["operationDigest"] as? Data
        let seals = (args["seals"] as? [[String: Any]]).flatMap { try? $0.map(Self.seal) }
        withClient(send) { native in
            guard let permitJson, let permit = try? OfflinePermit.parse(permitJson) else {
                return .failure("Offline:" + Self.offlineCode(.permitInvalid))
            }
            do {
                if method == "offlineSeal" {
                    guard let digest else { throw SentomaruError.invalidRequest(.PARAMS) }
                    return .success(Self.sealReply(try await native.client.sealOfflineOperation(permit: permit, operationDigest: digest)))
                }
                guard let seals else { throw SentomaruError.invalidRequest(.PARAMS) }
                return .success(try OfflineRequests.reconcileBody(permit: permit, seals: seals))
            } catch let error as OfflineError {
                return .failure("Offline:" + Self.offlineCode(error))
            }
        }
    }

    public static func offlineCode(_ error: OfflineError) -> String {
        switch error {
        case .permitInvalid: return "PERMIT_INVALID"
        case .permitExpired: return "PERMIT_EXPIRED"
        case .chainFull: return "CHAIN_FULL"
        case .invalidDigest: return "INVALID_DIGEST"
        case .clockUnavailable: return "CLOCK_UNAVAILABLE"
        }
    }

    /// The item of the reconciliation body: numbers as numbers, binary fields in base64url without padding (Android's map).
    public static func sealReply(_ seal: OfflineSeal) -> [String: Any] {
        ["seq": Int(seal.seq), "bootCount": Int(seal.bootCount), "elapsedRealtimeNanos": Int64(seal.elapsedRealtimeNanos),
         "wallClockMillis": Int64(seal.wallClockMillis), "operationDigest": OfflineChain.base64URL(seal.operationDigest),
         "prevHash": OfflineChain.base64URL(seal.prevHash), "hash": OfflineChain.base64URL(seal.hash),
         "signature": OfflineChain.base64URL(seal.signature)]
    }

    /// One seal map back (what `offlineSeal` replied, through the layer's JSON); anything else is `InvalidRequest:PARAMS`.
    public static func seal(_ map: [String: Any]) throws -> OfflineSeal {
        func number(_ key: String) throws -> NSNumber {
            guard let value = map[key] as? NSNumber, !isBool(value) else { throw SentomaruError.invalidRequest(.PARAMS) }
            return value
        }
        func bytes(_ key: String) throws -> Data {
            guard let text = map[key] as? String, let data = OfflineChain.fromBase64URL(text) else { throw SentomaruError.invalidRequest(.PARAMS) }
            return data
        }
        guard let seq = UInt32(exactly: try number("seq").int64Value), let boot = UInt32(exactly: try number("bootCount").int64Value),
              let elapsed = UInt64(exactly: try number("elapsedRealtimeNanos").int64Value),
              let wall = UInt64(exactly: try number("wallClockMillis").int64Value) else { throw SentomaruError.invalidRequest(.PARAMS) }
        return OfflineSeal(seq: seq, bootCount: boot, elapsedRealtimeNanos: elapsed, wallClockMillis: wall,
                           operationDigest: try bytes("operationDigest"), prevHash: try bytes("prevHash"), hash: try bytes("hash"),
                           signature: try bytes("signature"))
    }

    public static func transactionCode(_ error: TransactionError) -> String {
        switch error {
        case .notEnrolled: return "NOT_ENROLLED"
        case .keyInvalidated: return "KEY_INVALIDATED"
        case .cancelled: return "CANCELLED"
        case .lockedOut: return "LOCKED_OUT"
        case .noUserAuthentication: return "NO_USER_AUTHENTICATION"
        case .unavailable: return "UNAVAILABLE"
        case .signingFailed: return "SIGNING_FAILED"
        case .invalidSummary: return "INVALID_SUMMARY"
        case .screenCaptured: return "SCREEN_CAPTURED"
        }
    }

    // MARK: - Sealed assets (#840)

    public static let invalidArgument = "InvalidArgument"
    public static let assetNotFound = "AssetNotFound"

    /// A sealed asset key: relative, non-empty, no empty, `.` or `..` segment (the Android `validSealedKey`).
    static func validSealedKey(_ key: String) -> Bool {
        !key.isEmpty && key.utf16.count <= 512 && !key.split(separator: "/", omittingEmptySubsequences: false)
            .contains { $0.isEmpty || $0 == "." || $0 == ".." }
    }

    /// The SDK reader traps on a path outside `assets/`; Android throws there and answers `ChannelError`.
    static func canonicalAssetPath(_ path: String) -> Bool { path.hasPrefix("assets/") && path.count > "assets/".count }

    private func sealed(_ method: String, _ args: [String: Any], _ send: @escaping Reply) {
        if method == "sealedConfigure" {
            let raw = args["plainStringsKey"]
            let path = raw as? String
            guard let number = args["allowPlainFallback"] as? NSNumber, Self.isBool(number),
                  raw == nil || raw is NSNull || path.map(Self.validSealedKey) == true else {
                return send(.failure(Self.invalidArgument, message: "Invalid sealed configuration"))
            }
            guard path.map(Self.canonicalAssetPath) ?? true else {
                return send(.failure(Self.channelError, message: "Native sealed configure failed"))
            }
            lock.lock()
            sealedFallback = (number.boolValue, path)
            lock.unlock()
            return send(.success(nil))
        }
        guard let key = args["key"] as? String, Self.validSealedKey(key) else {
            return send(.failure(Self.invalidArgument, message: "Invalid sealed asset key"))
        }
        let load = method == "sealedLoad"
        if load && !Self.canonicalAssetPath(key) {
            return send(.failure(Self.channelError, message: "Native sealed read failed"))
        }
        // The state of `sealedConfigure` is taken now, in the order of the calls; the read runs off the serial queue.
        lock.lock()
        let fallback = sealedFallback
        lock.unlock()
        let bundle = sealedBundle
        let reader = SentomaruSealed.Reader.forBundle(bundle, allowPlainFallback: fallback.allow,
                                                      plainStringsPath: fallback.stringsPath)
        collect(send) {
            guard let reader else { return .failure(SentomaruSealed.Failure.notSealed.code) }
            do {
                if load { return .success(try reader.bytes(key)) }
                return .success(try reader.string(key))
            } catch let failure as SentomaruSealed.Failure {
                return .failure(failure.code)
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                return .failure(Self.assetNotFound, message: "Asset not found")
            } catch {
                return .failure(Self.channelError, message: "Native sealed read failed")
            }
        }
    }

    private func initialize(_ args: [String: Any], _ send: @escaping Reply) {
        let config: SentomaruConfig
        do { config = try Self.config(args) } catch { return send(.failure(Self.configurationError)) }
        let reattestation: Reattestation?
        do { reattestation = try Self.reattestation(args, hosts: config.allowedHosts) } catch { return send(.failure(Self.configurationError)) }
        if let refusal = lockSecurity(config, reattestation) { return send(refusal) }
        let factory = self.factory
        run(send) { [weak self] in
            let built: Native
            do { built = try factory(config) } catch let error as SentomaruError { throw error } catch {
                return .failure(Self.channelError, message: "Native initialize failed")
            }
            guard let self else { throw SentomaruError.cancelled }
            self.keep(built, routes: reattestation)
            return .success(nil)
        }
    }

    /// The client is read when the operation's turn comes, so a call queued behind `initialize` sees its result.
    private func withClient(_ send: @escaping Reply, _ body: @escaping @Sendable (Native) async throws -> BridgeReply) {
        run(send) { [weak self] in
            guard let self, !self.isDetached, let native = self.native else { return .failure(Self.notInitialized) }
            return try await body(native)
        }
    }

    /// A signals collection, off the main thread and outside the serial queue (it reads no client state).
    private func collect(_ send: @escaping Reply, _ body: @escaping @Sendable () -> BridgeReply) {
        Task.detached { send(body()) }
    }

    /// Enqueues `body` behind every operation enqueued before it (the order of the calls, taken under the lock).
    private func run(_ send: @escaping Reply, _ body: @escaping @Sendable () async throws -> BridgeReply) {
        lock.lock(); defer { lock.unlock() }
        let previous = tail
        tail = Task {
            await previous?.value
            let answer: BridgeReply
            do { answer = try await body() } catch { answer = Self.failure(error) }
            send(answer)
        }
    }

    // MARK: - Arguments and replies (pure, tested)

    public static func failure(_ error: Error) -> BridgeReply {
        if let error = error as? SentomaruError { return .failure(error.code, message: bridgeMessage(error)) }
        return .failure(channelError)
    }

    /// The message of a refusal, same format and order as the Android hybrid-core `bridgeMessage`: the code, then
    /// ` attestation-reason=<token>` and ` server-code=<code>` for a `ServerRejected` that has them. `server-code=` stays
    /// last (parsers anchor it at the end); an error without either keeps the code alone as its message, as before.
    /// Both tokens were already bounded by the transport; nothing else of the server body goes in.
    static func bridgeMessage(_ error: SentomaruError) -> String {
        guard case .serverRejected(_, let serverCode, let reason) = error else { return error.code }
        var parts = [error.code]
        if let reason { parts.append("attestation-reason=\(reason)") }
        if let serverCode { parts.append("server-code=\(serverCode)") }
        return parts.joined(separator: " ")
    }

    /// The channel's `initialize` map as an SDK configuration. Nothing defaulted but the 7-day grace period; anything
    /// missing or invalid (also what `SentomaruConfig` refuses) is `ConfigurationError`, as on Android.
    public static func config(_ args: [String: Any]) throws -> SentomaruConfig {
        struct Invalid: Error {}
        func text(_ key: String) throws -> String {
            guard let value = args[key] as? String, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw Invalid() }
            return value
        }
        guard let rawHosts = args["allowedHosts"] as? [Any], !rawHosts.isEmpty else { throw Invalid() }
        let hosts = try Set(rawHosts.map { item -> String in
            guard let host = item as? String else { throw Invalid() }
            return host
        })
        let graceDays: Int
        switch args["rotationGracePeriodDays"] {
        case nil, is NSNull: graceDays = 7
        case let number as NSNumber where !isBool(number): graceDays = number.intValue
        default: throw Invalid()
        }
        let renewalUrl: String?
        switch args["renewalUrl"] {
        case nil, is NSNull: renewalUrl = nil
        default: renewalUrl = try text("renewalUrl")
        }
        func bool(_ key: String) throws -> Bool {
            switch args[key] {
            case nil, is NSNull: return false
            case let flag as Bool: return flag
            default: throw Invalid()
            }
        }
        // Plano 43, lacuna 8: the wrapper layer names itself; absent = native, outside the closed list = ConfigurationError.
        let wrapper: String?
        switch args["sdkWrapper"] {
        case nil, is NSNull: wrapper = nil
        case let name as String: wrapper = name
        default: throw Invalid()
        }
        do {
            return try SentomaruConfig(organization: text("organization"), app: text("app"), environment: text("environment"),
                                       allowedHosts: hosts, enrollmentUrl: text("enrollmentUrl"),
                                       rotationGracePeriod: TimeInterval(graceDays) * 24 * 3600, renewalUrl: renewalUrl,
                                       declaredEnforce: try bool("declaredEnforce"),
                                       declaredInstallationResponse: try bool("declaredInstallationResponse"),
                                       wrapper: wrapper)
        } catch is Invalid {
            throw Invalid()
        } catch {
            throw Invalid() // slug, allowlist, URL or grace period refused by SentomaruConfig
        }
    }

    /// `challenge` (`id`, `token`, `expiresAtEpochMs`, `attestationChallengeB64`) and `requiresHardware`; `strongBox` is
    /// Android only and ignored. Anything malformed is `InvalidRequest:PARAMS`.
    public static func enrollmentArguments(_ args: [String: Any]) throws -> (EnrollmentChallenge, Bool) {
        guard let map = args["challenge"] as? [String: Any], let id = map["id"] as? String, let token = map["token"] as? String,
              let expires = map["expiresAtEpochMs"] as? NSNumber, !isBool(expires),
              let encoded = map["attestationChallengeB64"] as? String, let attestation = Data(base64Encoded: encoded)
        else { throw SentomaruError.invalidRequest(.PARAMS) }
        let requiresHardware: Bool
        switch args["requiresHardware"] {
        case nil, is NSNull: requiresHardware = false
        case let flag as Bool: requiresHardware = flag
        default: throw SentomaruError.invalidRequest(.PARAMS)
        }
        let challenge = try EnrollmentChallenge(id: id, token: token, attestationChallenge: attestation,
                                                expiresAt: Date(timeIntervalSince1970: Double(expires.int64Value) / 1000))
        return (challenge, requiresHardware)
    }

    /// The optional reattestation routes of `initialize` (Android `parseReattestation`): all three absent = none (nil); one
    /// URL without the other, a blank or non-`https` URL, a host outside `allowedHosts`, or an interval that is not a
    /// positive integer = invalid (`ConfigurationError`). The interval is checked and kept, not used (see `Reattestation`).
    public static func reattestation(_ args: [String: Any], hosts: Set<String>) throws -> Reattestation? {
        struct Invalid: Error {}
        func absent(_ key: String) -> Bool { args[key] == nil || args[key] is NSNull }
        if absent("reattestationChallengeUrl"), absent("reattestationSubmitUrl"), absent("reattestationMinIntervalSeconds") { return nil }
        func route(_ key: String) throws -> String {
            guard let text = args[key] as? String, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let parts = URLComponents(string: text), parts.scheme == "https", let host = parts.percentEncodedHost,
                  hosts.contains(host), parts.percentEncodedUser == nil, parts.percentEncodedPassword == nil else { throw Invalid() }
            return text
        }
        let interval: Int?
        switch args["reattestationMinIntervalSeconds"] {
        case nil, is NSNull: interval = nil
        case let number as NSNumber where !isBool(number) && number.doubleValue == Double(number.int64Value) && number.int64Value > 0:
            interval = Int(number.int64Value)
        default: throw Invalid()
        }
        return Reattestation(challengeUrl: try route("reattestationChallengeUrl"), submitUrl: try route("reattestationSubmitUrl"),
                             minIntervalSeconds: interval)
    }

    /// What `reattest`/`reattestIfDue` send, in the shape of Android's `reattestationReply`: `outcome` is `completed` (with
    /// `result`), `notNow` (`reason` = `RATE_LIMITED` or `UNAVAILABLE`, `retryAfterMs`, 0 when the server gave none) or
    /// `refused` (`code`, `status`). The evaluations the server adds (`buildMatch*`, `appIdentity*`) go as the server
    /// sent them, an absent member as `NSNull` (the JSON codecs of the layers hold no Swift optional).
    public static func reattestationReply(_ outcome: ReattestationOutcome) -> [String: Any] {
        switch outcome {
        case .completed(let r):
            func text(_ value: String?) -> Any { value ?? NSNull() }
            return ["outcome": "completed", "result": [
                "installationId": r.installationId, "challengeId": r.challengeId, "reattestedAt": r.reattestedAt,
                "hardwareStatus": r.hardwareStatus, "attestationStatus": r.attestationStatus,
                "attestationReason": text(r.attestationReason), "buildMatchState": text(r.buildMatchState),
                "buildMatchReason": text(r.buildMatchReason), "appIdentityState": text(r.appIdentityState),
                "appIdentityReason": text(r.appIdentityReason), "replayed": r.replayed,
            ] as [String: Any]]
        case .notNow(let reason, let retryAfter):
            return ["outcome": "notNow", "reason": reason.rawValue, "retryAfterMs": (retryAfter ?? 0) * 1000]
        case .refused(let code, let status):
            return ["outcome": "refused", "code": code, "status": status]
        }
    }

    public struct SignArguments: Sendable, Equatable {
        public let method: String
        public let targetURI: String
        public let operation: String
        public let body: Data
        public let optional: [String: String]
    }

    /// Same refusals as Android: no method = `METHOD`, no target = `TARGET_URI`, no operation or a non-text optional
    /// header = `HEADER_VALUE`. `body` arrives as `Data` (the native module converts the channel's typed data).
    public static func signArguments(_ args: [String: Any]) throws -> SignArguments {
        guard let method = args["method"] as? String else { throw SentomaruError.invalidRequest(.METHOD) }
        guard let target = args["targetUri"] as? String else { throw SentomaruError.invalidRequest(.TARGET_URI) }
        guard let operation = args["operation"] as? String else { throw SentomaruError.invalidRequest(.HEADER_VALUE) }
        let body: Data
        switch args["body"] {
        case nil, is NSNull: body = Data()
        case let bytes as Data: body = bytes
        default: throw SentomaruError.invalidRequest(.PARAMS)
        }
        var optional: [String: String] = [:]
        switch args["optional"] {
        case nil, is NSNull: break
        case let raw as [AnyHashable: Any]:
            for (key, value) in raw {
                guard let name = key as? String, let text = value as? String else { throw SentomaruError.invalidRequest(.HEADER_VALUE) }
                optional[name] = text
            }
        default: throw SentomaruError.invalidRequest(.HEADER_VALUE)
        }
        return SignArguments(method: method, targetURI: target, operation: operation, body: body, optional: optional)
    }

    public static func grantReply(_ grant: EnrollmentGrant) -> [String: String] {
        ["installationId": grant.installationId, "keyId": grant.keyId, "sessionId": grant.sessionId,
         "hardwareStatus": grant.hardwareStatus, "attestationStatus": grant.attestationStatus]
    }

    /// Header name to value (lowercase names, as the SDK builds them); the first value of a repeated name wins.
    public static func headersReply(_ signed: SignedMessage) -> [String: String] {
        var headers: [String: String] = [:]
        for header in signed.headers where headers[header.name] == nil { headers[header.name] = header.value }
        return headers
    }

    /// Why `renewSession` is not attempted now (the Android `renewalRefusalReply`), or nil to renew: inside the backoff
    /// of the last failed renewal = `RenewalBackoff` with the code of that failure in details; unable to renew at all
    /// (no renewal URL, not enrolled) = `InvalidRequest:PARAMS`.
    public static func renewalRefusal(_ gate: SentomaruClient.RenewalGate) -> BridgeReply? {
        if gate.backingOff { return .failure(renewalBackoff, details: gate.lastFailure) }
        if !gate.canRenewNow { return .failure(SentomaruError.invalidRequest(.PARAMS).code) }
        return nil
    }

    /// UTC ISO-8601 with milliseconds, the wire format of `SignalsSnapshot.json()` (`instant`, internal to Sentomaru).
    static func instant(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true, timeZone: TimeZone(identifier: "UTC")!))
    }

    /// Observations as the Android bridge sends them (state in lower case, `observedAt` ISO-8601, detail in `data`).
    public static func observationsReply(_ observations: [SignalObservation]) -> [[String: Any]] {
        observations.map { o in
            ["capabilityId": o.capabilityId, "version": o.version, "state": o.state.rawValue.lowercased(), "source": o.source,
             "observedAt": Self.instant(o.observedAt), "data": o.detail]
        }
    }

    /// The snapshot as the Android bridge sends it (`collectedAt`, `durationMs`, `observations`).
    public static func snapshotReply(_ snapshot: SignalsSnapshot, deviceThreat: Bool = false, virtualized: Bool = false) -> [String: Any] {
        let at = Self.instant(snapshot.collectedAt)
        return ["collectedAt": at, "durationMs": snapshot.durationMs,
                "observations": observationsReply(snapshot.observations) + (deviceThreat ? deviceThreatUnavailable(at: at) : [])
                    + (virtualized ? [virtualizedUnavailable(at: at)] : [])]
    }

    /// `app_virtualized` is Android-only: `unsupported` (vector `virtualizedIos`; the version is the catalog's).
    static func virtualizedUnavailable(at observedAt: String) -> [String: Any] {
        ["capabilityId": "app_virtualized", "version": "1.0.0", "state": "unsupported", "source": "client_observed",
         "observedAt": observedAt, "data": [String: String]()]
    }

    /// The D-24 device-threat capabilities: iOS gives an app no API for any of them, so each is `unsupported` (vector
    /// `deviceThreatIos`; versions are the catalog's).
    static func deviceThreatUnavailable(at observedAt: String) -> [[String: Any]] {
        [("a11y_risk", "1.0.0"), ("overlay", "1.0.0"), ("ime_untrusted", "1.0.0"), ("synthetic_input", "1.1.0"),
         ("known_malware", "1.0.0"), ("sms_app_untrusted", "1.0.0")].map { id, version in
            ["capabilityId": id, "version": version, "state": "unsupported", "source": "client_observed",
             "observedAt": observedAt, "data": [String: String]()]
        }
    }

    /// An optional channel `bool`: nil/absent = false, a boolean (`CFBoolean`) = its value, anything else = nil
    /// (`InvalidRequest:PARAMS`). An `NSNumber` 1 or 0 from a JS `number` is not a `bool`; `as Bool` would accept it.
    public static func flag(_ value: Any?) -> Bool? {
        switch value {
        case nil, is NSNull: return false
        case let number as NSNumber where isBool(number): return number.boolValue
        default: return nil
        }
    }

    /// The standard codec sends a JS `boolean` as an NSNumber of the boolean type; a count must not accept it.
    public static func isBool(_ number: NSNumber) -> Bool { CFGetTypeID(number) == CFBooleanGetTypeID() }
}
