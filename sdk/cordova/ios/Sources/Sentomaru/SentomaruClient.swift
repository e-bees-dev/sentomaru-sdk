import CryptoKit
import Foundation

/// The installation lifecycle on iOS, the Swift twin of the Android `SentomaruClient`: enroll (Secure Enclave request
/// key + App Attest), sign requests (RFC 9421 profile, same bytes as Android), renew the grant (J-04r) with an App
/// Attest assertion (D-09c), rotate (D-04d) and reset.
///
/// One instance per scope and store. Every operation is `async` and serialized on the instance, `send` included: a
/// signature waits for a renewal in progress, and one renewal runs at a time (the server orders renewals by the App
/// Attest counter). The public consumer transport is injected (`send`); `SentomaruTransport` is the URLSession one.
///
/// Not mirrored from Android: Play Integrity (C-04b), StrongBox, `requiresHardware` (always false, D-IOS9),
/// `reenrollmentReason` (D-04b; the App Attest attestation names no app version). Reattestation is not the Android
/// Key Attestation one: on iOS it is an App Attest assertion over the server's challenge (`reattest`, w220-18).
public final class SentomaruClient: @unchecked Sendable {
    public typealias EnrollmentSend = @Sendable (SignedMessage) async throws -> EnrollmentGrant
    public typealias RenewalSend = @Sendable (SignedMessage) async throws -> RenewedGrant

    /// J-04r: renew this long before the grant's lifetime ends.
    public static let renewalMargin: TimeInterval = 120
    /// J-04r: after a failed renewal, wait this long before trying again.
    public static let renewalBackoff: TimeInterval = 60
    /// Backoff after consecutive `ServerRejected:SUSPENDED` renewals: 5 s, 15 s, then 60 s.
    public static let suspendedRenewalBackoffSteps: [TimeInterval] = [5, 15, 60]
    /// Reserved operation of a renewal (server: SessionRenewalService.Operation).
    public static let renewOperation = "session_renew"
    /// D-04d: refusals of a resent rotation in which the server proves its body was not accepted.
    static let neverAccepted: Set<SentomaruError.Rejection> = [.EXPIRED, .REVOKED, .CONFLICT]

    public let config: SentomaruConfig
    let keys: InstallationKeys
    let store: InstallationStore
    let appAttest: AppAttestService
    let now: @Sendable () -> Date
    let offline: OfflineSealer
    /// Where the "this record was written by this install" marker lives (see `verifyInstallLocked`); nil = no check.
    let installMarker: UserDefaults?
    /// G18: the device identifier declared in enrollment and rotation bodies; nil = none declared.
    let deviceIdentifier: DeviceIdentifierSource?

    private let gate = AsyncSerial()
    // Mutable state below is only touched inside `gate.run`.
    private var lifecycleGeneration: Int64 = 0
    private var renewalFailedAt: Date?
    private var renewalFailureCode: String?
    private var currentRenewalBackoff: TimeInterval = SentomaruClient.renewalBackoff
    private var suspendedFailures = 0
    /// The `Retry-After` of the last reattestation answer that asked to wait (memory only; a new process asks again).
    private var reattestHold: (until: Date, seconds: Int, reason: ReattestationWait)?
    private static let maxReattestHold = 24 * 3600
    private var installVerified = false

    public init(config: SentomaruConfig, keys: InstallationKeys, store: InstallationStore, appAttest: AppAttestService,
                now: @escaping @Sendable () -> Date = { Date() },
                offlineStore: OfflineStateStore = KeychainOfflineStateStore(), offlineClocks: OfflineClocks = .live,
                installMarker: UserDefaults? = nil, deviceIdentifier: DeviceIdentifierSource? = nil) {
        self.installMarker = installMarker
        self.deviceIdentifier = deviceIdentifier
        self.offline = OfflineSealer(keys: keys, store: offlineStore, clocks: offlineClocks)
        self.config = config
        self.keys = keys
        self.store = store
        self.appAttest = appAttest
        self.now = now
    }

    // MARK: - Production wiring

    private static let registryLock = NSLock()
    nonisolated(unsafe) private static var registry: [String: SentomaruClient] = [:]

    /// One client per scope in this process: Secure Enclave keys and the record in the data protection Keychain
    /// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), and `DCAppAttestService`. A second call for the same
    /// scope returns the same client; the same scope with another allowlist, enrollment URL, renewal URL or grace period
    /// is `InvalidRequest:PARAMS`.
    @available(iOS 14.0, macOS 11.0, *)
    public static func live(config: SentomaruConfig) throws -> SentomaruClient {
        try registryLock.criticalSection {
            if let previous = registry[config.identity] {
                let same = previous.config.allowedHosts == config.allowedHosts && previous.config.enrollmentUrl == config.enrollmentUrl &&
                    previous.config.renewalUrl == config.renewalUrl && previous.config.rotationGracePeriod == config.rotationGracePeriod
                guard same else { throw SentomaruError.invalidRequest(.PARAMS) }
                return previous
            }
            let client = SentomaruClient(config: config, keys: SecureEnclaveKeys(), store: KeychainInstallationStore(config: config),
                                         appAttest: DeviceCheckAppAttestService(), installMarker: .standard,
                                         deviceIdentifier: KeychainDeviceIdentifier())
            registry[config.identity] = client
            return client
        }
    }

    // MARK: - State

    public func state() async throws -> InstallationState {
        try await gate.run {
            try await verifyInstallLocked()
            return try stateLocked()
        }
    }

    // MARK: - Reinstall fail-safe

    private var installMarkerKey: String { "sentomaru_installation_present.\(config.identity)" }

    /// A reinstall wipes the app's `UserDefaults` but not the Keychain: the installation record (and the Secure Enclave
    /// key blob it names) survive, the state reads `.enrolled`, and then the first renewal or signature fails with
    /// `KeyUnavailable` / `403 session-expired`, because App Attest and the Secure Enclave no longer vouch for the old
    /// identity. Seen on an iPhone 13 on 28/11/2026 (the Capacitor lab).
    ///
    /// With `installMarker` set (the `live` client does), a marker in `UserDefaults` says "this install wrote the record":
    /// it is set after a successful enrollment and removed by `reset()`. When a record exists and the marker does not,
    /// the record is from before a reinstall (or from an SDK that did not write the marker yet), so it is probed once
    /// without any network: one App Attest assertion with the stored key id and one Secure Enclave signature. If both
    /// work the marker is set and nothing changes (an app updated from an older SDK keeps its enrollment); if either
    /// says the key is gone or unusable (`keyInvalidated`, `keyUnavailable`) the stale record and the keys it owns are
    /// deleted and the state is `.notEnrolled`, so the app enrolls again. A probe that cannot decide (cancelled, storage
    /// unavailable, offline) changes nothing and is tried again on the next call. A record with no grant (an enrollment
    /// that never finished) has nothing to probe and is dropped the same way. Runs inside the gate, at most once per client.
    private func verifyInstallLocked() async throws {
        guard let defaults = installMarker, !installVerified else { return }
        if defaults.bool(forKey: installMarkerKey) { installVerified = true; return }
        guard let current = try record() else { return } // nothing stored: `enroll` sets the marker
        var stale = current.grant == nil
        if !stale {
            do {
                try await probeIdentity(current)
            } catch let error as SentomaruError {
                switch error {
                case .keyInvalidated, .keyUnavailable: stale = true
                default: return // cannot tell now: leave the record alone and ask again later
                }
            } catch {
                return
            }
        }
        if stale {
            lifecycleGeneration += 1
            clearRenewalBackoff()
            reattestHold = nil
            try keyCall { try keys.deleteOwned(prefix: "sentomaru.v1.\(config.identity).") }
            try storeWrite(nil)
        } else {
            defaults.set(true, forKey: installMarkerKey)
        }
        installVerified = true
    }

    /// One local App Attest assertion and one Secure Enclave signature over fixed probe bytes; sends nothing.
    private func probeIdentity(_ current: InstallationRecord) async throws {
        let probe = Data("sentomaru-install-probe".utf8)
        if let appAttestKeyId = current.appAttestKeyId {
            do {
                _ = try await appAttest.generateAssertion(appAttestKeyId, clientDataHash: Data(SHA256.hash(data: probe)))
            } catch { throw Self.attestError(error) }
        }
        _ = try keyCall { try keys.sign(current.alias, probe) }
    }

    private func markInstalled() { installMarker?.set(true, forKey: installMarkerKey); installVerified = installMarker != nil }

    public func retiredKeys() async throws -> [RetiredKey] { try await gate.run { try record()?.retiredKeys ?? [] } }

    public func sessionId() async throws -> String? { try await gate.run { try record()?.grant?.sessionId } }

    /// D-25: the alias of the installation's key, the base of the transaction key's alias (`<alias>.tx`); nil before the
    /// first enrollment. A new installation (re-enrollment) gets a new alias, so an old transaction key is not reused.
    public func installationAlias() async throws -> String? { try await gate.run { try record()?.alias } }

    // MARK: - Offline proof chain (D-26)

    /// Seals one operation of an offline window under `permit` (the Android `sealOfflineOperation`). `operationDigest` is the
    /// SHA-256 of the operation's payload, which never leaves the app. Needs the installation key and no grant: the window is
    /// offline. Makes no network call. A permit past its `validUntil`, a full chain or a digest that is not 32 bytes is an
    /// `OfflineError`, never a seal.
    public func sealOfflineOperation(permit: OfflinePermit, operationDigest: Data) async throws -> OfflineSeal {
        try await gate.run {
            guard let record = try record() else { throw SentomaruError.notEnrolled }
            guard try keyCall({ try keys.exists(record.alias) }) else { throw SentomaruError.keyInvalidated }
            return try offline.seal(alias: record.alias, permit: permit, operationDigest: operationDigest)
        }
    }

    /// The signed request that asks for a permit (`operation` `offline_permit`, empty body); the app's backend forwards it.
    public func offlinePermitRequest(targetURI: String) async throws -> SignedMessage {
        try await sign(method: "POST", targetURI: targetURI, operation: OfflineRequests.permitOperation, body: Data())
    }

    /// The signed reconciliation request (`operation` `offline_reconcile`) carrying the seals in order (the Android
    /// `reconcileOfflineChain`). Call it online, after the grant was renewed: the batch never renews the grant. The verdict
    /// goes to the consumer's backend, not back to the app.
    public func reconcileOfflineChainRequest(targetURI: String, permit: OfflinePermit, seals: [OfflineSeal]) async throws -> SignedMessage {
        let body = try OfflineRequests.reconcileBody(permit: permit, seals: seals)
        return try await sign(method: "POST", targetURI: targetURI, operation: OfflineRequests.reconcileOperation, body: body)
    }

    private func stateLocked() throws -> InstallationState {
        guard let record = try record() else { return .notEnrolled }
        if record.body != nil, !(try keyCall { try keys.exists(record.alias) }) { return .keyInvalidated }
        return record.grant == nil ? .enrollmentRequired : .enrolled
    }

    private func requireEnrolled() throws {
        switch try stateLocked() {
        case .notEnrolled: throw SentomaruError.notEnrolled
        case .enrollmentRequired: throw SentomaruError.enrollmentRequired
        case .keyInvalidated: throw SentomaruError.keyInvalidated
        case .enrolled: return
        }
    }

    // MARK: - Enrollment

    /// Enrolls with `challenge`: generates the Secure Enclave request key, attests its SPKI with App Attest
    /// (`clientDataHash = SHA-256(attestationChallenge ‖ SPKI)`), freezes the body, signs it and hands it to `send`.
    /// A retry with the same challenge resends the same bytes; another challenge while one is pending is
    /// `EnrollmentRequired` (call `reset()`). Without App Attest or Secure Enclave: `unsupported(...)`, nothing kept.
    public func enroll(_ challenge: EnrollmentChallenge, send: EnrollmentSend) async throws -> EnrollmentGrant {
        try await gate.run { try await enrollLocked(challenge, send: send) }
    }

    private func enrollLocked(_ challenge: EnrollmentChallenge, send: EnrollmentSend) async throws -> EnrollmentGrant {
        try checkCancelled()
        try await verifyInstallLocked()
        let generation = lifecycleGeneration
        var pending = try record()
        if try stateLocked() == .keyInvalidated { throw SentomaruError.keyInvalidated }
        if let existing = pending {
            if existing.challenge != challenge { throw SentomaruError.enrollmentRequired }
            if let grant = existing.grant { return grant }
        }
        if now() >= challenge.expiresAt { throw SentomaruError.challengeExpired }
        if pending == nil {
            // Fail before creating anything: never an enrollment "without attestation".
            guard appAttest.isSupported else { throw SentomaruError.unsupported(.APP_ATTEST) }
            let alias = "sentomaru.v1.\(config.identity).v1.\(UUIDText.random())"
            pending = InstallationRecord(scopeIdentity: config.identity, alias: alias, challenge: challenge)
            try storeWrite(pending) // ownership persisted before generation, recoverable after process death
        }
        var current = pending!
        if current.body == nil {
            do {
                let spki = try keyCall { try keys.exists(current.alias) ? try keys.publicKey(current.alias) : try keys.generate(current.alias) }
                let evidence = try await attest(attestationChallenge: challenge.attestationChallenge, spki: spki, record: &current)
                current.body = try EnrollmentBody.encode(token: challenge.token, publicKey: spki, appAttest: evidence, config: config,
                                                         deviceId: deviceIdentifier?.identifier())
                current.publicKey = spki
                current.appAttestKeyId = evidence.keyId
            } catch SentomaruError.unsupported(let capability) {
                try? keys.delete(current.alias)
                try storeWrite(nil)
                throw SentomaruError.unsupported(capability)
            }
            try storeWrite(current) // exact frozen bytes durable before the first network side effect
        }
        try checkCancelled()
        let alias = current.alias
        let request = try FrozenRequest(method: "POST", targetURI: config.enrollmentUrl,
                                        headers: config.headers(session: challenge.id, operation: "enroll"), body: current.body!)
        let signed = try MessageSigner.sign(request, params: try SignatureParams.now(now(), keyId: challenge.id, nonce: UUIDText.random())) { base in
            try self.keyCall { try self.keys.sign(alias, base) }
        }
        try checkCancelled()
        if generation != lifecycleGeneration { throw SentomaruError.cancelled }
        let grant = try await deliver(send, signed)
        try checkCancelled() // cancelled after the server effect: the frozen bytes remain for an idempotent retry
        if generation != lifecycleGeneration { throw SentomaruError.cancelled }
        guard grant.keyId == challenge.id else { throw SentomaruError.invalidRequest(.PARAMS) }
        let issued = grant.issued(at: now()) // J-04r: the renewal schedule starts at receipt
        current.grant = issued
        try storeWrite(current)
        markInstalled()
        return issued
    }

    // MARK: - Rotation (D-04d)

    /// Replaces the active key with a new Secure Enclave key and a new App Attest attestation, proven with the current
    /// key (`predecessor`), so the server re-enrolls this installation. The current key keeps signing until the new
    /// grant arrives and stays on the device for `rotationGracePeriod`. Same recovery rules as Android (§2.4).
    public func rotate(_ challenge: EnrollmentChallenge, send: EnrollmentSend) async throws -> EnrollmentGrant {
        try await gate.run { try await rotateLocked(challenge, send: send) }
    }

    private func rotateLocked(_ challenge: EnrollmentChallenge, send: EnrollmentSend) async throws -> EnrollmentGrant {
        try checkCancelled()
        try await verifyInstallLocked()
        let generation = lifecycleGeneration
        try requireEnrolled()
        let current = try record()!
        if now() >= challenge.expiresAt { throw SentomaruError.challengeExpired }
        var attesting = current // holds the App Attest key id between generateKey and a successful attestKey
        var pending = current.pendingRotation
        if let stale = pending, stale.challenge != challenge {
            // A body already handed to `send` may be committed with its answer lost: its identical replay gets the
            // original grant even with its challenge expired. Adopt it instead of rotating again.
            if stale.sent, let grant = try await recoverSentRotation(current, stale, generation: generation, send: send) {
                return grant
            }
            try? keys.delete(stale.alias)
            pending = nil
            attesting.pendingRotation = nil // the dropped record must not outlive its key: a later resend would fail with the key gone
            try storeWrite(attesting)
        }
        if pending == nil {
            guard appAttest.isSupported else { throw SentomaruError.unsupported(.APP_ATTEST) }
            let newAlias = "sentomaru.v1.\(config.identity).v\(current.generation + 1).\(UUIDText.random())"
            do {
                let spki = try keyCall { try keys.generate(newAlias) }
                let evidence = try await attest(attestationChallenge: challenge.attestationChallenge, spki: spki, record: &attesting)
                let previous = current.grant!.installationId
                let proof = try keyCall {
                    try keys.sign(current.alias, ReenrollmentProof.message(config: config, previousInstallation: previous,
                                                                             challengeId: challenge.id, newKeySpki: spki))
                }
                guard proof.count == 64 else { throw SentomaruError.keyUnavailable }
                let body = try EnrollmentBody.encode(token: challenge.token, publicKey: spki, appAttest: evidence,
                                                     predecessor: ReenrollmentProof.member(previousInstallation: previous, signature: proof),
                                                     config: config, deviceId: deviceIdentifier?.identifier())
                pending = PendingRotation(alias: newAlias, challenge: challenge, body: body, publicKey: spki,
                                          appAttestKeyId: evidence.keyId, sent: false)
            } catch {
                try? keys.delete(newAlias) // never persisted: the current key stays active
                throw error
            }
        }
        return try await sendRotation(current, pending!, generation: generation, send: send)
    }

    private func recoverSentRotation(_ current: InstallationRecord, _ pending: PendingRotation, generation: Int64,
                                     send: EnrollmentSend) async throws -> EnrollmentGrant? {
        do {
            return try await sendRotation(current, pending, generation: generation, send: send)
        } catch SentomaruError.serverRejected(let reason, _, _) where Self.neverAccepted.contains(reason) {
            return nil
        } catch SentomaruError.reenrollmentRefused {
            try? keys.delete(pending.alias)
            var dropped = current
            dropped.pendingRotation = nil
            try storeWrite(dropped)
            throw SentomaruError.reenrollmentRefused
        }
    }

    private func sendRotation(_ current: InstallationRecord, _ frozen: PendingRotation, generation: Int64,
                              send: EnrollmentSend) async throws -> EnrollmentGrant {
        func persist(_ rotation: PendingRotation) throws {
            var record = current
            record.pendingRotation = rotation
            try storeWrite(record)
        }
        if current.pendingRotation != frozen { try persist(frozen) }
        let challenge = frozen.challenge
        try checkCancelled()
        let request = try FrozenRequest(method: "POST", targetURI: config.enrollmentUrl,
                                        headers: config.headers(session: challenge.id, operation: "enroll"), body: frozen.body)
        let signed = try MessageSigner.sign(request, params: try SignatureParams.now(now(), keyId: challenge.id, nonce: UUIDText.random())) { base in
            try self.keyCall { try self.keys.sign(frozen.alias, base) }
        }
        try checkCancelled()
        if generation != lifecycleGeneration { throw SentomaruError.cancelled }
        let pending = frozen.markedSent()
        if pending != frozen { try persist(pending) } // before `send`: the answer can be lost after the commit
        let grant = try await deliver(send, signed)
        try checkCancelled()
        if generation != lifecycleGeneration { throw SentomaruError.cancelled }
        guard grant.keyId == challenge.id else { throw SentomaruError.invalidRequest(.PARAMS) }
        let retiredAt = now()
        let issued = grant.issued(at: retiredAt)
        let rotated = InstallationRecord(
            scopeIdentity: config.identity, alias: pending.alias, challenge: challenge, body: pending.body, grant: issued,
            generation: current.generation + 1,
            retiredKeys: current.retiredKeys + [RetiredKey(alias: current.alias, retiredAt: retiredAt,
                                                           expiresAt: retiredAt.addingTimeInterval(config.rotationGracePeriod))],
            pendingRotation: nil, publicKey: pending.publicKey, appAttestKeyId: pending.appAttestKeyId)
        try storeWrite(rotated)
        _ = try prune(rotated)
        return issued
    }

    // MARK: - Signing

    /// Signs final frozen bytes with the active key. The host must be an allowlisted `https` host and the scope and
    /// session headers must be the client's; checked before the private key is used.
    public func signRequest(_ frozen: FrozenRequest) async throws -> SignedMessage {
        try await gate.run {
            try await verifyInstallLocked()
            return try signRequestLocked(frozen)
        }
    }

    /// Freezes and signs `body` for `operation` with the current grant. `optional` carries only the signed optional
    /// headers (`x-sentomaru-signals`, `x-sentomaru-operation-id`); anything else is `InvalidRequest:HEADER_NAME`.
    public func sign(method: String, targetURI: String, operation: String, body: Data,
                     optional: [String: String] = [:], expectedSession: String? = nil) async throws -> SignedMessage {
        try await gate.run {
            guard Set(Profile.optionalHeaders).isSuperset(of: optional.keys) else { throw SentomaruError.invalidRequest(.HEADER_NAME) }
            try await verifyInstallLocked()
            try requireEnrolled()
            let session = try record()!.grant!.sessionId
            // LIFE-02: a resend after a renewal signs only under the grant that renewal produced.
            if let expectedSession, session != expectedSession { throw SentomaruError.cancelled }
            let headers = config.headers(session: session, operation: operation).merging(optional) { first, _ in first }
            return try signRequestLocked(try FrozenRequest(method: method, targetURI: targetURI, headers: headers, body: body))
        }
    }

    private func signRequestLocked(_ frozen: FrozenRequest) throws -> SignedMessage {
        try checkCancelled()
        try config.checkHost(frozen.targetURI)
        try requireEnrolled()
        let record = try record()!
        let grant = record.grant!
        let expected = config.headers(session: grant.sessionId, operation: frozen.headers["x-sentomaru-operation"] ?? "")
        if expected.contains(where: { frozen.headers[$0.key] != $0.value }) { throw SentomaruError.invalidRequest(.HEADER_VALUE) }
        let alias = record.alias
        return try MessageSigner.sign(frozen, params: try SignatureParams.now(now(), keyId: grant.keyId, nonce: UUIDText.random())) { base in
            try self.keyCall { try self.keys.sign(alias, base) }
        }
    }

    // MARK: - Renewal (J-04r + D-09c)

    /// One consistent snapshot of the renewal gate (Android `RenewalGate`).
    public struct RenewalGate: Equatable, Sendable {
        public let backingOff: Bool
        public let canRenewNow: Bool
        public let lastFailure: String?
    }

    public func needsRenewal() async throws -> Bool { try await gate.run { try needsRenewalLocked() } }
    public func canRenewNow() async throws -> Bool { try await gate.run { try renewable() && !backoffRunning() } }
    public func renewalBackingOff() async throws -> Bool { try await gate.run { try renewable() && backoffRunning() } }
    public func lastRenewalFailure() async throws -> String? { try await gate.run { try renewalGateLocked().lastFailure } }
    public func renewalGate() async throws -> RenewalGate { try await gate.run { try renewalGateLocked() } }

    private func needsRenewalLocked() throws -> Bool {
        guard try renewable(), !backoffRunning() else { return false }
        return try record()!.grant!.renewalDue(now: now(), maxMargin: Self.renewalMargin)
    }

    private func renewalGateLocked() throws -> RenewalGate {
        let renewable = try renewable()
        let running = backoffRunning()
        let backingOff = renewable && running
        return RenewalGate(backingOff: backingOff, canRenewNow: renewable && !running,
                           lastFailure: backingOff ? renewalFailureCode : nil)
    }

    private func renewable() throws -> Bool { try config.renewalUrl != nil && stateLocked() == .enrolled }

    private func backoffRunning() -> Bool {
        guard let failed = renewalFailedAt else { return false }
        return now() < failed.addingTimeInterval(currentRenewalBackoff)
    }

    private func renewalFailed(_ at: Date, _ error: SentomaruError?) {
        renewalFailedAt = at
        renewalFailureCode = error?.code
        if case .serverRejected(.SUSPENDED, _, _)? = error {
            currentRenewalBackoff = Self.suspendedRenewalBackoffSteps[min(suspendedFailures, Self.suspendedRenewalBackoffSteps.count - 1)]
            suspendedFailures += 1
        } else {
            currentRenewalBackoff = Self.renewalBackoff
            suspendedFailures = 0
        }
    }

    private func clearRenewalBackoff() {
        renewalFailedAt = nil
        renewalFailureCode = nil
        currentRenewalBackoff = Self.renewalBackoff
        suspendedFailures = 0
    }

    /// Renews only when `needsRenewal` still holds under the client's serialization; nil when nothing was due.
    public func renewIfDue(send: RenewalSend) async throws -> EnrollmentGrant? {
        try await gate.run { try needsRenewalLocked() ? try await renewLocked(send: send) : nil }
    }

    /// The server said `session-expired`: the next `needsRenewal` answers true. `signedSession` is the session of the
    /// request the answer belongs to: when the grant is another one now (logout, account switch) nothing is written.
    public func markGrantStale(signedSession: String? = nil) async throws {
        try await gate.run { try markGrantStaleLocked(signedSession: signedSession) }
    }

    private func markGrantStaleLocked(signedSession: String?) throws {
        guard var current = try record(), let grant = current.grant else { return }
        if let signedSession, grant.sessionId != signedSession { return }
        current.grant = grant.stale()
        try storeWrite(current)
    }

    /// The server said `session-expired` about a request signed with `signedSession`: marks the grant stale and
    /// renews it in one step under the client's serialization. When the grant is another one now (logout, account
    /// switch) nothing is written and nothing is sent: `cancelled`. LIFE-02.
    public func renewAfterExpiry(signedSession: String?, send: RenewalSend) async throws -> EnrollmentGrant {
        try await gate.run {
            try markGrantStaleLocked(signedSession: signedSession)
            return try await renewLocked(send: send, expectedSession: signedSession)
        }
    }

    /// Renews the grant: `POST renewalUrl`, operation `session_renew`, signed by the request key over the current
    /// grant, body exactly `{"appAssertion":"<base64 CBOR>"}` (D-09c) with an App Attest assertion over
    /// `SHA-256("sentomaru-app-assertion-v1\n" ‖ sessionId ‖ "\n" ‖ nonce ‖ "\n" ‖ b64url(SHA-256(SPKI)))`, where
    /// `nonce` is this request's `Signature-Input` nonce. A new assertion (and nonce) on every attempt.
    ///
    /// Failure keeps the current grant and starts the backoff. `enrollmentRequired` from `send` (403
    /// `session-unavailable`, which is also every assertion refusal) and an App Attest key that is no longer valid
    /// drop the grant: `state()` is `enrollmentRequired` and the app calls `reset()` + `enroll()`.
    public func renew(send: RenewalSend, expectedSession: String? = nil) async throws -> EnrollmentGrant {
        try await gate.run { try await renewLocked(send: send, expectedSession: expectedSession) }
    }

    private func renewLocked(send: RenewalSend, expectedSession: String? = nil) async throws -> EnrollmentGrant {
        try checkCancelled()
        guard let url = config.renewalUrl else { throw SentomaruError.invalidRequest(.PARAMS) }
        try await verifyInstallLocked()
        try requireEnrolled()
        let current = try record()!
        let grant = current.grant!
        // LIFE-02: renewing was decided on an answer about `expectedSession`; with the grant read here, under the
        // client's serialization, it must still be that one.
        if let expectedSession, grant.sessionId != expectedSession { throw SentomaruError.cancelled }
        let generation = lifecycleGeneration
        guard let appAttestKeyId = current.appAttestKeyId else { throw SentomaruError.keyInvalidated }
        let spki = try current.publicKey ?? keyCall { try keys.publicKey(current.alias) }
        let nonce = UUIDText.random()
        let assertion: Data
        do {
            assertion = try await appAttest.generateAssertion(
                appAttestKeyId, clientDataHash: AppAttestBinding.assertionClientDataHash(sessionId: grant.sessionId, nonce: nonce, spki: spki))
        } catch {
            let mapped = Self.attestError(error)
            if mapped == .cancelled { throw mapped }
            if mapped == .keyInvalidated { // the App Attest key is gone: the server would refuse; enroll again
                try dropGrant(current)
                throw SentomaruError.enrollmentRequired
            }
            renewalFailed(now(), mapped)
            throw mapped
        }
        guard (1...AppAttestBinding.maxAssertion).contains(assertion.count) else {
            renewalFailed(now(), .keyUnavailable)
            throw SentomaruError.keyUnavailable
        }
        try checkCancelled()
        let request = try FrozenRequest(method: "POST", targetURI: url,
                                        headers: config.headers(session: grant.sessionId, operation: Self.renewOperation),
                                        body: AppAttestBinding.renewalBody(assertion: assertion))
        let alias = current.alias
        let signed = try MessageSigner.sign(request, params: try SignatureParams.now(now(), keyId: grant.keyId, nonce: nonce)) { base in
            try self.keyCall { try self.keys.sign(alias, base) }
        }
        let sentAt = now() // conservative: the server's lifetime starts after this
        let renewed: RenewedGrant
        do {
            renewed = try await deliver(send, signed)
        } catch SentomaruError.cancelled {
            throw SentomaruError.cancelled
        } catch SentomaruError.enrollmentRequired {
            try dropGrant(current) // the chain is over: enroll again (no backoff left)
            throw SentomaruError.enrollmentRequired
        } catch let error as SentomaruError {
            renewalFailed(sentAt, error)
            throw error
        } catch {
            renewalFailed(sentAt, nil)
            throw error
        }
        if generation != lifecycleGeneration { throw SentomaruError.cancelled }
        guard renewed.keyId == grant.keyId, renewed.installationId == grant.installationId else {
            renewalFailed(sentAt, .invalidRequest(.PARAMS))
            throw SentomaruError.invalidRequest(.PARAMS)
        }
        let next = try EnrollmentGrant(installationId: grant.installationId, keyId: grant.keyId, sessionId: renewed.sessionId,
                                       hardwareStatus: grant.hardwareStatus, attestationStatus: grant.attestationStatus,
                                       issuedAt: sentAt, ttlSeconds: renewed.ttlSeconds)
        var updated = current
        updated.grant = next
        try storeWrite(updated)
        clearRenewalBackoff()
        return next
    }

    private func dropGrant(_ current: InstallationRecord) throws {
        clearRenewalBackoff()
        var dropped = current
        dropped.grant = nil
        try storeWrite(dropped)
    }

    // MARK: - Reattestation (w220-18, iOS by App Attest assertion)

    public typealias ReattestationSend = @Sendable (SignedMessage) async throws -> ReattestationAnswer
    /// Reserved operations of the two steps (server: ReattestationService).
    public static let reattestChallengeOperation = "reattest_challenge"
    public static let reattestOperation = "reattest"

    /// The two steps of the reattestation (contract `reattestation-v1.md` 1.1), inside the client's serialization so the
    /// App Attest counter is never raced by a renewal of this instance (design B, rule 4). `challengeUrl` and `submitUrl`
    /// are the consumer's public routes (allowlisted `https` hosts, as every signed request). `send` forwards one signed
    /// message and returns the answer; a thrown error is `.notNow(.UNAVAILABLE)` (`cancelled` is rethrown).
    ///
    /// One call = one challenge and one submission, no retry inside: `409 replay` and `503` are `.notNow(.UNAVAILABLE)`,
    /// `429` is `.notNow(.RATE_LIMITED)` with the server's `Retry-After`. A refused assertion is still `.completed`
    /// (`passed` false): the server recorded it. A `Retry-After` of a `429` or `503` is kept in memory (at most 24 h): until
    /// it ends the next call answers the same `.notNow` with the seconds left, without any request. So a submission whose
    /// answer was lost (the server may hold `passed`, the app does not learn it: one call never resends a body) costs one
    /// `429` and no more until the interval ends. Local failures throw as a renewal does (`notEnrolled`,
    /// `keyInvalidated` when there is no App Attest key, `keyUnavailable`, `cancelled`).
    public func reattest(challengeUrl: String, submitUrl: String, send: ReattestationSend) async throws -> ReattestationOutcome {
        try await gate.run { try await reattestLocked(challengeUrl: challengeUrl, submitUrl: submitUrl, send: send) }
    }

    private func reattestLocked(challengeUrl: String, submitUrl: String, send: ReattestationSend) async throws -> ReattestationOutcome {
        try checkCancelled()
        try await verifyInstallLocked()
        try requireEnrolled()
        let current = try record()!
        let grant = current.grant!
        guard let appAttestKeyId = current.appAttestKeyId else { throw SentomaruError.keyInvalidated }
        let spki = try current.publicKey ?? keyCall { try keys.publicKey(current.alias) }
        let generation = lifecycleGeneration
        if let hold = reattestHold {
            let left = hold.until.timeIntervalSince(now())
            // A clock moved back would stretch the wait past what the server asked: then ask the server again.
            if left > 0, left <= TimeInterval(hold.seconds) { return .notNow(hold.reason, retryAfterSeconds: Int(left.rounded(.up))) }
            reattestHold = nil
        }

        func deliver(_ url: String, _ operation: String, _ body: Data) async throws -> ReattestationAnswer? {
            let request = try FrozenRequest(method: "POST", targetURI: url,
                                            headers: config.headers(session: grant.sessionId, operation: operation), body: body)
            let signed = try signRequestLocked(request)
            do {
                return try await send(signed)
            } catch SentomaruError.cancelled {
                throw SentomaruError.cancelled
            } catch is CancellationError {
                throw SentomaruError.cancelled
            } catch {
                return nil
            }
        }
        func waitOrRefuse(_ answer: ReattestationAnswer) -> ReattestationOutcome {
            switch answer.status {
            case 429, 503:
                let reason: ReattestationWait = answer.status == 429 ? .RATE_LIMITED : .UNAVAILABLE
                if let asked = answer.retryAfterSeconds, asked > 0 {
                    let seconds = min(asked, Self.maxReattestHold)
                    reattestHold = (now().addingTimeInterval(TimeInterval(seconds)), seconds, reason)
                }
                return .notNow(reason, retryAfterSeconds: answer.retryAfterSeconds)
            case 409 where ReattestationParsing.code(answer) == "replay": return .notNow(.UNAVAILABLE, retryAfterSeconds: nil)
            default: return .refused(code: ReattestationParsing.code(answer), status: answer.status)
            }
        }

        // 1. Challenge (body not read by the server).
        guard let issued = try await deliver(challengeUrl, Self.reattestChallengeOperation, Data("{}".utf8)) else {
            return .notNow(.UNAVAILABLE, retryAfterSeconds: nil)
        }
        guard issued.status == 200 || issued.status == 201 else { return waitOrRefuse(issued) }
        guard let challenge = ReattestationParsing.challenge(issued) else { return .refused(code: "unexpected-answer", status: issued.status) }
        if generation != lifecycleGeneration { throw SentomaruError.cancelled }

        // 2. The assertion over the challenge, then the submission.
        let assertion: Data
        do {
            assertion = try await appAttest.generateAssertion(
                appAttestKeyId, clientDataHash: AppAttestBinding.reattestClientDataHash(challengeId: challenge.id, challenge: challenge.bytes, spki: spki))
        } catch {
            throw Self.attestError(error)
        }
        guard (1...AppAttestBinding.maxAssertion).contains(assertion.count) else { throw SentomaruError.keyUnavailable }
        try checkCancelled()
        guard let answer = try await deliver(submitUrl, Self.reattestOperation,
                                             AppAttestBinding.reattestationBody(challengeId: challenge.id, assertion: assertion)) else {
            return .notNow(.UNAVAILABLE, retryAfterSeconds: nil)
        }
        guard answer.status == 200 else { return waitOrRefuse(answer) }
        guard let result = ReattestationParsing.result(answer), result.challengeId == challenge.id,
              result.installationId == grant.installationId else {
            return .refused(code: "unexpected-answer", status: answer.status)
        }
        return .completed(result)
    }

    // MARK: - Reset

    /// Explicit local reset only (server revocation stays with the consumer). Deletes every key this scope owns and
    /// the record. App Attest keys cannot be deleted (no API); a new enrollment generates a new one.
    public func reset() async throws {
        try await gate.run {
            lifecycleGeneration += 1
            clearRenewalBackoff()
            reattestHold = nil
            try keyCall { try keys.deleteOwned(prefix: "sentomaru.v1.\(config.identity).") }
            try storeWrite(nil)
            installMarker?.removeObject(forKey: installMarkerKey)
            installVerified = false
        }
    }

    // MARK: - Helpers

    private func record() throws -> InstallationRecord? {
        let current: InstallationRecord?
        do { current = try store.read() } catch let error as SentomaruError { throw error } catch {
            throw SentomaruError.storageUnavailable
        }
        guard let current else { return nil }
        guard current.scopeIdentity == config.identity, current.alias.hasPrefix("sentomaru.v1.\(config.identity).") else {
            throw SentomaruError.keyInvalidated
        }
        return try prune(current)
    }

    private func prune(_ record: InstallationRecord) throws -> InstallationRecord {
        guard !record.retiredKeys.isEmpty else { return record }
        let instant = now()
        let expired = record.retiredKeys.filter { instant >= $0.expiresAt }
        guard !expired.isEmpty else { return record }
        for item in expired { try? keys.delete(item.alias) }
        var updated = record
        updated.retiredKeys = record.retiredKeys.filter { instant < $0.expiresAt }
        try storeWrite(updated)
        return updated
    }

    private func storeWrite(_ record: InstallationRecord?) throws {
        do { try store.write(record) } catch let error as SentomaruError { throw error } catch {
            throw SentomaruError.storageUnavailable
        }
    }

    private func keyCall<T>(_ body: () throws -> T) throws -> T {
        do { return try body() } catch let error as SentomaruError { throw error } catch {
            throw SentomaruError.keyUnavailable
        }
    }

    private func checkCancelled() throws { if Task.isCancelled { throw SentomaruError.cancelled } }

    /// Attests `spki` with App Attest. The key id is persisted in `record.attestingKeyId` before `attestKey`; a retry
    /// reuses it. Apple's rule: after `serverUnavailable` (`networkUnavailable` here) the same key may be attested again;
    /// after a success or any other failure it may not, so the id is cleared then.
    private func attest(attestationChallenge: Data, spki: Data, record: inout InstallationRecord) async throws -> AppAttestEvidence {
        guard appAttest.isSupported else { throw SentomaruError.unsupported(.APP_ATTEST) }
        let keyId: String
        if let saved = record.attestingKeyId, AppAttestBinding.validKeyId(saved) {
            keyId = saved
        } else {
            do { keyId = try await appAttest.generateKey() } catch { throw Self.attestError(error) }
            guard AppAttestBinding.validKeyId(keyId) else { throw SentomaruError.keyUnavailable }
            record.attestingKeyId = keyId
            try storeWrite(record)
        }
        let object: Data
        do {
            object = try await appAttest.attestKey(
                keyId, clientDataHash: AppAttestBinding.attestationClientDataHash(attestationChallenge: attestationChallenge, spki: spki))
        } catch {
            let mapped = Self.attestError(error)
            if mapped != .networkUnavailable && mapped != .cancelled {
                record.attestingKeyId = nil
                try? storeWrite(record)
            }
            throw mapped
        }
        record.attestingKeyId = nil
        try storeWrite(record)
        guard (1...AppAttestBinding.maxAttestationObject).contains(object.count) else { throw SentomaruError.keyUnavailable }
        return AppAttestEvidence(keyId: keyId, attestationObject: object)
    }

    static func attestError(_ error: Error) -> SentomaruError {
        if let error = error as? SentomaruError { return error }
        if error is CancellationError { return .cancelled }
        return .keyUnavailable
    }

    /// `send` errors: `SentomaruError` as is, cancellation as `cancelled`, `URLError` as `networkUnavailable`
    /// (Android `IOException`); anything else propagates unchanged.
    private func deliver<T>(_ send: @Sendable (SignedMessage) async throws -> T, _ signed: SignedMessage) async throws -> T {
        do {
            return try await send(signed)
        } catch let error as SentomaruError {
            throw error
        } catch is CancellationError {
            throw SentomaruError.cancelled
        } catch let error as URLError {
            throw error.code == .cancelled ? SentomaruError.cancelled : SentomaruError.networkUnavailable
        }
    }
}
