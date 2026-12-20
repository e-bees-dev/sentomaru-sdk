import Foundation
#if canImport(Sentomaru)
import Sentomaru
#endif
#if canImport(UIKit)
import UIKit
#endif

/// What a channel call answers, without any Flutter type (the plugin turns it into `FlutterResult` values).
/// `value` holds only channel-codec values (String, NSNumber, Bool, arrays, dictionaries, nil).
struct BridgeReply: @unchecked Sendable, Equatable {
    enum Kind: Equatable { case success, failure, notImplemented }

    let kind: Kind
    let value: Any?
    let code: String?
    let message: String?
    let details: String?

    static func success(_ value: Any?) -> BridgeReply {
        BridgeReply(kind: .success, value: value, code: nil, message: nil, details: nil)
    }
    /// PlatformException `code` and `message`. The message is the Android one for the plugin's own codes
    /// (`SentomaruFlutterBridge.messages`) and the code itself for the SDK's codes, as on Android; never a server body
    /// or a request value.
    static func failure(_ code: String, details: String? = nil, message: String? = nil) -> BridgeReply {
        BridgeReply(kind: .failure, value: nil, code: code,
                    message: message ?? SentomaruFlutterBridge.messages[code] ?? code, details: details)
    }
    static let notImplemented = BridgeReply(kind: .notImplemented, value: nil, code: nil, message: nil, details: nil)

    /// Kind, code, details and value; the message is checked on its own (tests).
    static func == (a: BridgeReply, b: BridgeReply) -> Bool {
        a.kind == b.kind && a.code == b.code && a.details == b.details && String(describing: a.value) == String(describing: b.value)
    }
}

/// D-10b: the iOS side of the `sentomaru_flutter` method channel, the Swift twin of the Android
/// `SentomaruFlutterPlugin` handlers, over the Swift SDK of `sdk/ios` (D-10a). Same method names, arguments, replies and
/// error codes as Android where iOS has an equivalent:
///
/// - `initialize`: `SentomaruClient.live(config:)` (Secure Enclave keys, data protection Keychain
///   `ThisDeviceOnly`, `DCAppAttestService`) and `SentomaruTransport` (allowlist, no redirect). `playIntegrityCloudProjectNumber`
///   and the reattestation routes are ignored (Google only; reattestation is `ReattestationUnsupported` in Dart).
/// - `enroll`/`rotate`: App Attest attestation of the Secure Enclave key; `strongBox` ignored; `requiresHardware: true`
///   refused before anything is created (`InvalidRequest:PARAMS`): an App Attest installation is `device_attested`,
///   never `hardware`, so the server would refuse it with 422 anyway (D-IOS9) and an App Attest key would be spent.
/// - `sign`: renewal first when due (J-04r with the D-09c assertion; a failure keeps the grant), then the signature.
/// - `renewSession`: same gate as Android (`RenewalBackoff` with the failure in details, else `InvalidRequest:PARAMS`).
/// - `reenrollmentReason`: always nil (D-04b has no iOS equivalent: an App Attest attestation names no app version).
/// - `collectSignals` (D-10e): the six catalog 1.0.0 observations of the SDK's `SignalsCollector` (Android map format:
///   state in lower case, `observedAt` ISO-8601, detail in `data`). `collectSignalsSnapshot` (D-10e): the snapshot map of
///   Android (`collectedAt`, `durationMs`, `observations`); `rasp` and `expectedSignerDigests` only add the D-05 and D-12c
///   ids as `unsupported` (no iOS check exists; the digests are never read here). Both run off the main thread and off
///   the serial queue (they touch no client state, as the Android collectors need no `initialize`). Reattestation is
///   answered in Dart before the channel on iOS, so it is not implemented.
/// - `sealedConfigure`/`sealedLoad`/`sealedString` (#753, w205): the SDK's `SentomaruSealed.Reader` over what
///   `sentomaru seal-ios --flutter` wrote into the app bundle (`assets/sentomaru/sealed/`, bound to `CFBundleIdentifier`
///   and the integer `CFBundleVersion`). The canonical path of a `pubspec.yaml` key is `assets/flutter_assets/<key>`, as on
///   Android; the plain fallback of a debug build reads Flutter's own copy (`Frameworks/App.framework/flutter_assets/<key>`).
///   Same wire codes as Android (`not-sealed`, `integrity`, `format-unsupported`, `AssetNotFound`, `InvalidArgument`).
///
/// Order: every call that reaches the native client runs on one serial queue per bridge, in the order the calls
/// arrived, each to its end before the next starts (the Android single-thread executor). So `sign` does its renewal
/// and its signature with nothing in between, and of two `initialize` calls the later one wins, as on Android. Errors are
/// the SDK's stable codes (`Unsupported:APP_ATTEST`, `Unsupported:SECURE_ENCLAVE`, `ServerRejected:SUSPENDED`, ...);
/// anything else is `ChannelError`.
///
/// Arguments of the wrong type (a body that is not bytes, a non-numeric expiry) are `InvalidRequest:PARAMS` here, where
/// the Android handler fails its cast and answers `ChannelError`.
final class SentomaruFlutterBridge: @unchecked Sendable {
    /// The native objects of one `initialize`, replaced together.
    struct Native: Sendable {
        let client: SentomaruClient
        let enroll: SentomaruClient.EnrollmentSend
        let renew: SentomaruClient.RenewalSend
    }

    typealias Factory = @Sendable (SentomaruConfig) throws -> Native
    typealias Reply = @Sendable (BridgeReply) -> Void

    static let notInitialized = "NotInitialized"
    static let configurationError = "ConfigurationError"
    static let channelError = "ChannelError"
    static let renewalBackoff = "RenewalBackoff"
    static let scaffold = "sentomaru_flutter:0.0.1"
    /// The messages of the Android plugin for its own codes (`SentomaruFlutterPlugin.kt`).
    static let messages: [String: String] = [
        notInitialized: "Sentomaru native client not initialized",
        configurationError: "Invalid or missing Sentomaru configuration",
        channelError: "Native error",
    ]

    /// Production wiring: one client per scope in the process (the SDK registry) and the URLSession transport.
    static let live: Factory = { config in
        let client = try SentomaruClient.live(config: config)
        let transport = SentomaruTransport(config: config)
        return Native(client: client, enroll: transport.enroll, renew: transport.renew)
    }

    /// Production confirmation screen (Plan 44 F4): resolves the top-most view controller on the main actor.
    static let liveConfirmation: @Sendable (ConfirmationTexts) async -> TransactionConfirming? = { texts in
        #if canImport(UIKit)
        await MainActor.run {
            guard let top = SentomaruFlutterBridge.topViewController() else { return nil }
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

    private let factory: Factory
    private let transactionKeys: @Sendable () -> TransactionKeys
    private let transactionConfirmation: @Sendable (ConfirmationTexts) async -> TransactionConfirming?
    private let signals: SignalsCollector
    /// D-15c (iOS): the signal events of the EventChannel; nothing is built while Dart does not listen.
    let eventHub = SignalEventsHub()
    private let lock = NSLock()
    private var current: Native?
    private var detached = false
    /// The tail of the serial queue: each operation waits for the previous one to finish (see the class comment).
    private var tail: Task<Void, Never>?

    /// #753: the bundle the sealed reader opens (the app's; a test passes its own) and the `sealedConfigure` state.
    private let sealedBundle: Bundle
    private var sealedFallback: (allow: Bool, stringsPath: String?) = (false, nil)

    init(factory: @escaping Factory = SentomaruFlutterBridge.live, signals: SignalsCollector = SignalsCollector(),
         transactionKeys: @escaping @Sendable () -> TransactionKeys = { SecureEnclaveTransactionKeys() },
         transactionConfirmation: @escaping @Sendable (ConfirmationTexts) async -> TransactionConfirming? = SentomaruFlutterBridge.liveConfirmation,
         sealedBundle: Bundle = .main) {
        self.sealedBundle = sealedBundle
        self.transactionKeys = transactionKeys
        self.transactionConfirmation = transactionConfirmation
        self.factory = factory
        self.signals = signals
    }

    /// The collector of one collection: the shared one, with the events of the current subscription (none when nobody listens).
    private func collector() -> SignalsCollector {
        var collector = signals
        collector.events = eventHub.current()
        return collector
    }

    private var native: Native? { lock.lock(); defer { lock.unlock() }; return current }

    /// The engine went away: replies still in flight are dropped and new calls are refused.
    func detach() {
        lock.lock(); defer { lock.unlock() }
        detached = true
        current = nil
        eventHub.cancel()
        SentomaruScreenShield.shared.reset()
    }

    private func keep(_ built: Native) {
        lock.lock(); defer { lock.unlock() }
        guard !detached else { return } // an initialize that ends after the detach keeps nothing
        current = built
    }

    /// Tests only: whether an `initialize` result is kept.
    var isInitializedForTesting: Bool { native != nil }

    private var isDetached: Bool { lock.lock(); defer { lock.unlock() }; return detached }

    /// Handles one call. `arguments` is the decoded map of the call (typed data already turned into `Data` by the
    /// plugin); it is read synchronously here, so nothing of it crosses into the task.
    func handle(_ method: String, _ arguments: [String: Any]?, reply: @escaping Reply) {
        let args = arguments ?? [:]
        let send: Reply = { [weak self] answer in
            guard let self, !self.isDetached else { return }
            reply(answer)
        }
        switch method {
        case "scaffoldInfo": send(.success(Self.scaffold))
        case "initialize": initialize(args, send)
        case "state": withClient(send) { native in .success(try await native.client.state().rawValue) }
        case "reenrollmentReason": withClient(send) { _ in .success(nil) }
        case "enroll", "rotate":
            // Parsed now (the arguments do not cross into the task); a refusal is answered after NotInitialized, as on Android.
            let parsed = Result { try Self.enrollmentArguments(args) }
            let rotate = method == "rotate"
            withClient(send) { native in
                let parsed = try parsed.get()
                // D-IOS9: the request key is always the Secure Enclave one and the server never gives an App Attest
                // installation `hardware`; asking for it cannot succeed, so nothing is generated or attested.
                if parsed.1 { throw SentomaruError.invalidRequest(.PARAMS) }
                let grant = rotate ? try await native.client.rotate(parsed.0, send: native.enroll)
                    : try await native.client.enroll(parsed.0, send: native.enroll)
                return .success(Self.grantReply(grant))
            }
        case "sign":
            let parsed = Result { try Self.signArguments(args) }
            withClient(send) { native in
                let request = try parsed.get()
                // J-04r: renew a grant near its lifetime before signing; a failure keeps the current grant (the request
                // still goes out and the server decides) and the SDK backs off.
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
            let signals = collector()
            collect(send) { .success(Self.observationsReply(signals.snapshot().observations)) }
        case "collectSignalsSnapshot":
            let signals = collector()
            guard let rasp = Self.flag(args["rasp"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            let appIntegrity = !(args["expectedSignerDigests"] == nil || args["expectedSignerDigests"] is NSNull)
            guard let screen = Self.flag(args["screen"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            // F-08 parity: `session` adds `call_active` (CXCallObserver, catalog 1.22.0); absent = false.
            guard let session = Self.flag(args["session"]) else { return send(.failure(SentomaruError.invalidRequest(.PARAMS).code)) }
            if screen {
                // D-27: `UIScreen` is read on the main thread only (off it the two screen ids are UNKNOWN/partial). The
                // collection has a 135 ms deadline, so the main thread is held that long at most.
                Task { @MainActor in
                    send(.success(Self.snapshotReply(signals.snapshot(
                        rasp: rasp, appIntegrity: appIntegrity, screen: true, session: session,
                        instrumentation: rasp, binaryIntegrity: rasp, iosRasp: rasp,
                        bundleIntegrity: rasp ? .init() : nil))))
                }
            } else {
                collect(send) {
                    .success(Self.snapshotReply(signals.snapshot(
                        rasp: rasp, appIntegrity: appIntegrity, session: session,
                        instrumentation: rasp, binaryIntegrity: rasp, iosRasp: rasp,
                        bundleIntegrity: rasp ? .init() : nil)))
                }
            }
        case "txKeyCreate", "txKeyCommit", "txKeyAbort", "txSign", "txConfirmAndSign", "txIsEnrolled", "txDiscard":
            transaction(method, args, send)
        case "offlineSeal", "offlineReconcileBody":
            offline(method, args, send)
        case "markScreen":
            guard let screen = args["screen"] as? String else {
                send(.failure(SentomaruError.invalidRequest(.PARAMS).code))
                return
            }
            let secure: Bool
            switch args["secure"] {
            case nil, is NSNull: secure = true
            case let flag as Bool: secure = flag
            default:
                send(.failure(SentomaruError.invalidRequest(.PARAMS).code))
                return
            }
            do {
                try SentomaruScreenShield.shared.markScreen(screen, secure: secure)
                send(.success(nil))
            } catch {
                send(.failure(SentomaruError.invalidRequest(.PARAMS).code))
            }
        case "unmarkScreen":
            if let screen = args["screen"] as? String {
                SentomaruScreenShield.shared.unmarkScreen(screen)
            }
            send(.success(nil))
        case "sealedConfigure", "sealedLoad", "sealedString":
            sealed(method, args, send)
        default:
            send(.notImplemented)
        }
    }

    // MARK: - Sealed assets (#753)

    static let invalidArgument = "InvalidArgument"
    static let assetNotFound = "AssetNotFound"
    static let flutterAssets = "assets/flutter_assets/"
    static let flutterBundleAssets = "Frameworks/App.framework/flutter_assets/"

    /// A `pubspec.yaml` asset key: relative, non-empty, no empty, `.` or `..` segment (the Android plugin's rule).
    static func validSealedKey(_ key: String) -> Bool {
        !key.isEmpty && key.count <= 512 && !key.split(separator: "/", omittingEmptySubsequences: false)
            .contains { $0.isEmpty || $0 == "." || $0 == ".." }
    }

    /// The reader of this bundle with the current fallback; nil when the bundle has no iOS binding (nothing can be sealed in it).
    private func sealedReader() -> SentomaruSealed.Reader? {
        lock.lock()
        let fallback = sealedFallback
        lock.unlock()
        guard let info = sealedBundle.infoDictionary, let root = sealedBundle.resourceURL,
              let (package, versionCode) = SentomaruSealed.Reader.binding(info) else { return nil }
        let files = SentomaruSealed.Reader.fileSource(root)
        let flutter = SentomaruSealed.Reader.fileSource(root.appendingPathComponent(Self.flutterBundleAssets))
        // Sealed entries are at the bundle root; a plain file (fallback only) is Flutter's own copy in App.framework.
        let source: @Sendable (String, Int) -> Data? = { name, limit in
            name.hasPrefix(Self.flutterAssets) ? flutter(String(name.dropFirst(Self.flutterAssets.count)), limit) : files(name, limit)
        }
        return SentomaruSealed.Reader(package: package, versionCode: versionCode, allowPlainFallback: fallback.allow,
                                      plainStringsPath: fallback.stringsPath, source: source)
    }

    private func sealed(_ method: String, _ args: [String: Any], _ send: @escaping Reply) {
        if method == "sealedConfigure" {
            let key = args["plainStringsKey"]
            guard let allow = args["allowPlainFallback"] as? Bool,
                  key == nil || key is NSNull || (key as? String).map(Self.validSealedKey) == true else {
                return send(.failure(Self.invalidArgument, message: "Invalid sealed configuration"))
            }
            lock.lock()
            sealedFallback = (allow, (key as? String).map { Self.flutterAssets + $0 })
            lock.unlock()
            return send(.success(nil))
        }
        guard let key = args["key"] as? String, method == "sealedString" ? !key.isEmpty : Self.validSealedKey(key) else {
            return send(.failure(Self.invalidArgument, message: "Invalid sealed asset key"))
        }
        let reader = sealedReader()
        collect(send) {
            guard let reader else { return .failure(SentomaruSealed.Failure.notSealed.code) }
            do {
                if method == "sealedLoad" { return .success(try reader.bytes(Self.flutterAssets + key)) }
                return .success(try reader.string(key))
            } catch let failure as SentomaruSealed.Failure {
                return .failure(failure.code)
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                return .failure(Self.assetNotFound, details: Self.assetNotFound, message: "Asset not found")
            } catch {
                return .failure(Self.channelError, message: "Native sealed read failed")
            }
        }
    }

    /// D-25 (iOS): the transaction key of the installation, `<installationAlias>.tx` in the Secure Enclave. Runs behind the
    /// serial queue (it reads the installation alias). A `TransactionError` is the closed code `Transaction:<CASE>`; the
    /// signature value is the header `x-sentomaru-tx-signature`, which the app passes to the interceptor. The server
    /// enrolls an iOS key as advisory evidence only: it never proves presence (contract, section 6).
    /// `txKeyCreate` only STAGES a new key (returns its SPKI); the key that signs is untouched until `txKeyCommit`, which the app
    /// calls after the server's `201`. `txKeyAbort` drops the staged key. Same closed codes as Android; no new code.
    private func transaction(_ method: String, _ args: [String: Any], _ send: @escaping Reply) {
        let make = self.transactionKeys
        let makeConfirmation = self.transactionConfirmation
        // Arguments are read before the closure (a dictionary of `Any` is not Sendable).
        let biometricFlag = Self.flag(args["biometricOnly"])
        let biometricOnly = args["biometricOnly"] == nil || args["biometricOnly"] is NSNull ? true : (biometricFlag ?? true)
        let validFlag = biometricFlag != nil
        let operationId = args["operationId"] as? String
        let body = args["body"] as? Data
        let reason = (args["reason"] as? String) ?? TransactionSigner.defaultReason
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
                    guard let confirmation = await makeConfirmation(request.texts) else {
                        throw TransactionError.unavailable
                    }
                    return .success(try await signer.confirmAndSign(
                        operationId: request.operationId,
                        body: request.body,
                        summary: request.summary,
                        confirmation: confirmation,
                        reason: request.reason
                    ))
                default:
                    guard let operationId, let body else { throw SentomaruError.invalidRequest(.PARAMS) }
                    return .success(try await signer.sign(operationId: operationId, body: body, reason: reason))
                }
            } catch let error as TransactionError {
                return .failure("Transaction:" + Self.transactionCode(error))
            }
        }
    }

    struct ConfirmAndSignArguments: Sendable {
        let operationId: String
        let body: Data
        let summary: TransactionSummary
        let texts: ConfirmationTexts
        let reason: String
    }

    /// Plan 44 F4: parses `txConfirmAndSign` arguments synchronously on the caller's thread.
    static func confirmAndSignArguments(_ args: [String: Any]) throws -> ConfirmAndSignArguments {
        guard let operationId = args["operationId"] as? String,
              let body = args["body"] as? Data,
              let summaryMap = args["summary"] as? [String: Any],
              let amount = summaryMap["amount"] as? String,
              let currency = summaryMap["currency"] as? String,
              let recipientName = summaryMap["recipientName"] as? String,
              let recipientKey = summaryMap["recipientKey"] as? String
        else { throw SentomaruError.invalidRequest(.PARAMS) }

        let recipientInstitution: String?
        switch summaryMap["recipientInstitution"] {
        case nil, is NSNull: recipientInstitution = nil
        case let value as String: recipientInstitution = value
        default: throw SentomaruError.invalidRequest(.PARAMS)
        }

        let summary = TransactionSummary(
            amount: amount,
            currency: currency,
            recipientName: recipientName,
            recipientKey: recipientKey,
            recipientInstitution: recipientInstitution
        )

        var texts = ConfirmationTexts()
        switch args["texts"] {
        case nil, is NSNull: break
        case let rawTexts as [String: Any]:
            for (key, rawValue) in rawTexts {
                guard let value = rawValue as? String,
                      !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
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

        return ConfirmAndSignArguments(
            operationId: operationId,
            body: body,
            summary: summary,
            texts: texts,
            reason: reason
        )
    }

    /// D-26 (iOS): `offlineSeal` seals one operation under the permit (the `201` body of `offline-permits`, as received) and
    /// returns the seal as the map of a reconciliation item; `offlineReconcileBody` builds the strict JSON body from the permit and
    /// the seals (bytes), which the app then signs with the normal `sign` (operation `offline_reconcile`). The permit request is the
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

    static func offlineCode(_ error: OfflineError) -> String {
        switch error {
        case .permitInvalid: return "PERMIT_INVALID"
        case .permitExpired: return "PERMIT_EXPIRED"
        case .chainFull: return "CHAIN_FULL"
        case .invalidDigest: return "INVALID_DIGEST"
        case .clockUnavailable: return "CLOCK_UNAVAILABLE"
        }
    }

    /// The item of the reconciliation body: numbers as numbers, binary fields in base64url without padding.
    static func sealReply(_ seal: OfflineSeal) -> [String: Any] {
        ["seq": Int(seal.seq), "bootCount": Int(seal.bootCount), "elapsedRealtimeNanos": Int64(seal.elapsedRealtimeNanos),
         "wallClockMillis": Int64(seal.wallClockMillis), "operationDigest": OfflineChain.base64URL(seal.operationDigest),
         "prevHash": OfflineChain.base64URL(seal.prevHash), "hash": OfflineChain.base64URL(seal.hash),
         "signature": OfflineChain.base64URL(seal.signature)]
    }

    static func seal(_ map: [String: Any]) throws -> OfflineSeal {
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
        return OfflineSeal(seq: seq, bootCount: boot, elapsedRealtimeNanos: elapsed, wallClockMillis: wall, operationDigest: try bytes("operationDigest"),
                           prevHash: try bytes("prevHash"), hash: try bytes("hash"), signature: try bytes("signature"))
    }

    static func transactionCode(_ error: TransactionError) -> String {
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

    private func initialize(_ args: [String: Any], _ send: @escaping Reply) {
        let config: SentomaruConfig
        do { config = try Self.config(args) } catch { return send(.failure(Self.configurationError)) }
        let factory = self.factory
        run(send) { [weak self] in
            let built: Native
            do { built = try factory(config) } catch let error as SentomaruError { throw error } catch {
                return .failure(Self.channelError, message: "Native initialize failed")
            }
            guard let self else { throw SentomaruError.cancelled }
            self.keep(built)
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

    /// D-10e: a signals collection, off the main thread and outside the serial queue (it reads no client state).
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

    static func failure(_ error: Error) -> BridgeReply {
        if let error = error as? SentomaruError { return .failure(error.code) }
        return .failure(channelError)
    }

    /// The channel's `initialize` map as an SDK configuration. Nothing defaulted but the 7-day grace period; anything
    /// missing or invalid (also what `SentomaruConfig` refuses) is `ConfigurationError`, as on Android.
    static func config(_ args: [String: Any]) throws -> SentomaruConfig {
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
        // D-F1: absent = false, the same default as the native SDK.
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
    static func enrollmentArguments(_ args: [String: Any]) throws -> (EnrollmentChallenge, Bool) {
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

    struct SignArguments: Sendable, Equatable {
        let method: String
        let targetURI: String
        let operation: String
        let body: Data
        let optional: [String: String]
    }

    /// Same refusals as Android: no method = `METHOD`, no target = `TARGET_URI`, no operation or a non-text optional
    /// header = `HEADER_VALUE`. `body` arrives as `Data` (the plugin converts the typed data).
    static func signArguments(_ args: [String: Any]) throws -> SignArguments {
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

    static func grantReply(_ grant: EnrollmentGrant) -> [String: String] {
        ["installationId": grant.installationId, "keyId": grant.keyId, "sessionId": grant.sessionId,
         "hardwareStatus": grant.hardwareStatus, "attestationStatus": grant.attestationStatus]
    }

    /// Header name to value (lowercase names, as the SDK builds them); the first value of a repeated name wins.
    static func headersReply(_ signed: SignedMessage) -> [String: String] {
        var headers: [String: String] = [:]
        for header in signed.headers where headers[header.name] == nil { headers[header.name] = header.value }
        return headers
    }

    /// Why `renewSession` is not attempted now (Android `renewalRefusalReply`), or nil to renew: inside the backoff of
    /// the last failed renewal = `RenewalBackoff` with the code of that failure in details; unable to renew at all (no
    /// renewal URL, not enrolled) = `InvalidRequest:PARAMS`.
    static func renewalRefusal(_ gate: SentomaruClient.RenewalGate) -> BridgeReply? {
        if gate.backingOff { return .failure(renewalBackoff, details: gate.lastFailure) }
        if !gate.canRenewNow { return .failure(SentomaruError.invalidRequest(.PARAMS).code) }
        return nil
    }

    /// D-10e: observations as the Android plugin sends them (`SentomaruFlutterPlugin.handleCollectSignals`).
    static func observationsReply(_ observations: [SignalObservation]) -> [[String: Any]] {
        observations.map { o in
            ["capabilityId": o.capabilityId, "version": o.version, "state": o.state.rawValue.lowercased(), "source": o.source,
             "observedAt": SignalsSnapshot.instant(o.observedAt), "data": o.detail]
        }
    }

    /// D-10e: the snapshot as the Android plugin sends it (`snapshotReply`).
    static func snapshotReply(_ snapshot: SignalsSnapshot) -> [String: Any] {
        ["collectedAt": SignalsSnapshot.instant(snapshot.collectedAt), "durationMs": snapshot.durationMs,
         "observations": observationsReply(snapshot.observations)]
    }

    /// An optional channel `bool`: nil/absent = false, a boolean (`CFBoolean`) = its value, anything else = nil
    /// (`InvalidRequest:PARAMS`). Review R N1: an `NSNumber` 1 or 0 from a Dart `int` is not a `bool`; `as Bool` would
    /// accept it.
    static func flag(_ value: Any?) -> Bool? {
        switch value {
        case nil, is NSNull: return false
        case let number as NSNumber where isBool(number): return number.boolValue
        default: return nil
        }
    }

    /// The standard codec sends Dart `bool` as an NSNumber of the boolean type; a count must not accept it.
    static func isBool(_ number: NSNumber) -> Bool { CFGetTypeID(number) == CFBooleanGetTypeID() }
}

/// D-15c (iOS): the EventChannel side of the Swift `SentomaruSignalEvents`. While Dart listens there is ONE
/// `SentomaruSignalEvents` (a new one per subscription, so a new listener sees the first observation of each capability again),
/// fed by the collections of the bridge; each event reaches `post` on the main queue (where the Flutter sink is called) as the
/// same map the Android EventChannel sends. On cancel, or when the engine detaches, the instance is dropped: nothing is kept
/// once Dart stops listening. Informative events only; the Swift SDK emits them for seven capabilities and only the ones the
/// collection really ran appear (the bridge collects `root_indicated`, `debug_attached` and `emulator_detected`).
final class SignalEventsHub: @unchecked Sendable {
    private let lock = NSLock()
    private var events: SentomaruSignalEvents?
    private var generation = 0

    /// The instance the collections feed while Dart listens; nil otherwise (no event is built then).
    func current() -> SentomaruSignalEvents? { lock.lock(); defer { lock.unlock() }; return events }

    func listen(post: @escaping @Sendable ([String: Any]) -> Void) {
        let instance = SentomaruSignalEvents()
        lock.lock()
        generation += 1
        let mine = generation
        events = instance
        lock.unlock()
        // A sink of an older subscription never receives: each listener checks it is still the current one.
        instance.addListener(queue: .main) { [weak self] event in
            guard let self, self.isCurrent(mine) else { return }
            post(SignalEventsHub.reply(event))
        }
    }

    func cancel() {
        lock.lock(); defer { lock.unlock() }
        generation += 1
        events = nil
    }

    private func isCurrent(_ mine: Int) -> Bool { lock.lock(); defer { lock.unlock() }; return generation == mine && events != nil }

    /// What the EventChannel sends to Dart for one event (the keys of the Android reply; closed vocabulary only).
    static func reply(_ event: SentomaruSignalEvent) -> [String: Any] {
        ["kind": "signal", "type": event.type, "capabilityId": event.capabilityId, "capabilityVersion": event.capabilityVersion,
         "state": event.state.rawValue, "reasonCodes": event.reasonCodes, "catalogVersion": event.catalogVersion,
         "sequence": event.sequence]
    }
}
