import CryptoKit
import Foundation
@testable import SentomaruHybridCore
import Sentomaru
import XCTest

// D-22: unit tests of SentomaruHybridBridge, the dispatcher any RN/Capacitor/Cordova iOS native module forwards its
// calls to. They run on the Mac host (`swift test`, no Secure Enclave, no App Attest): the SDK client is built with
// software keys, an in-memory store, a fake App Attest and a fake server (`send`), as sdk/ios's own tests do. The
// real objects (Secure Enclave, data protection Keychain, DCAppAttestService, URLSession transport) are only proven
// on a device, same as the Flutter plugin's own iOS bridge tests this file is the twin of. Consuming Sentomaru as a
// separate module (the real shape RN/Capacitor/Cordova will use, unlike Flutter's vendored-source pod) means the
// internal `SignalsEnvironment`/`SignalsCollector(environment:...)` test seams are out of reach here: the signals
// tests below use the live collector, like the Flutter suite's own `testCollectSignalsLive`.

final class SoftwareKeys: InstallationKeys, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: P256.Signing.PrivateKey] = [:]
    private(set) var generated = 0

    private func locked<T>(_ body: () throws -> T) rethrows -> T { lock.lock(); defer { lock.unlock() }; return try body() }

    func exists(_ alias: String) throws -> Bool { locked { keys[alias] != nil } }
    func generate(_ alias: String) throws -> Data {
        locked {
            let key = P256.Signing.PrivateKey()
            keys[alias] = key
            generated += 1
            return key.publicKey.derRepresentation
        }
    }
    func publicKey(_ alias: String) throws -> Data {
        try locked {
            guard let key = keys[alias] else { throw SentomaruError.keyInvalidated }
            return key.publicKey.derRepresentation
        }
    }
    func sign(_ alias: String, _ bytes: Data) throws -> Data {
        try locked {
            guard let key = keys[alias] else { throw SentomaruError.keyInvalidated }
            return try key.signature(for: bytes).rawRepresentation
        }
    }
    func delete(_ alias: String) throws { locked { keys[alias] = nil } }
    func deleteOwned(prefix: String) throws { locked { keys = keys.filter { !$0.key.hasPrefix(prefix) } } }
    var count: Int { locked { keys.count } }
}

/// Keys of a device without a Secure Enclave (the production `SecureEnclaveKeys` throws this from `generate`).
private final class NoSecureEnclaveKeys: InstallationKeys, @unchecked Sendable {
    func exists(_ alias: String) throws -> Bool { false }
    func generate(_ alias: String) throws -> Data { throw SentomaruError.unsupported(.SECURE_ENCLAVE) }
    func publicKey(_ alias: String) throws -> Data { throw SentomaruError.keyInvalidated }
    func sign(_ alias: String, _ bytes: Data) throws -> Data { throw SentomaruError.keyInvalidated }
    func delete(_ alias: String) throws {}
    func deleteOwned(prefix: String) throws {}
}

final class MemoryStore: InstallationStore, @unchecked Sendable {
    private let lock = NSLock()
    private var record: InstallationRecord?

    func read() throws -> InstallationRecord? { lock.lock(); defer { lock.unlock() }; return record }
    func write(_ record: InstallationRecord?) throws { lock.lock(); defer { lock.unlock() }; self.record = record }
}

extension NSLock {
    func scoped<T>(_ body: () throws -> T) rethrows -> T { lock(); defer { unlock() }; return try body() }
}

final class FakeAppAttest: AppAttestService, @unchecked Sendable {
    private let lock = NSLock()
    private let supported: Bool
    private(set) var generatedKeys = 0
    private(set) var assertions = 0

    init(supported: Bool = true) { self.supported = supported }

    var isSupported: Bool { supported }
    func generateKey() async throws -> String {
        lock.scoped { generatedKeys += 1 }
        return Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64EncodedString()
    }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data(repeating: 1, count: 64) + clientDataHash }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.scoped { assertions += 1 }
        return Data(repeating: 2, count: 32) + clientDataHash
    }
}

/// A clock the test moves forward (the SDK's renewal schedule reads it).
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var offset: TimeInterval = 0
    func now() -> Date { lock.scoped { Date().addingTimeInterval(offset) } }
    func advance(_ seconds: TimeInterval) { lock.scoped { offset += seconds } }
}

/// The consumer backend stand-in: answers enrollments with a grant for the challenge and renewals with a new session.
final class FakeServer: @unchecked Sendable {
    private let lock = NSLock()
    let installationId = UUID().uuidString.lowercased()
    var renewalFailure: SentomaruError?
    var enrollmentFailure: SentomaruError?
    private(set) var enrollBodies: [Data] = []
    private(set) var renewBodies: [Data] = []
    private(set) var lastSession = UUID().uuidString.lowercased()

    func enroll(_ signed: SignedMessage) async throws -> EnrollmentGrant {
        try lock.scoped { try enrollSync(signed) }
    }

    private func enrollSync(_ signed: SignedMessage) throws -> EnrollmentGrant {
        enrollBodies.append(signed.body)
        if let enrollmentFailure { throw enrollmentFailure }
        let keyId = signed.header("x-sentomaru-session")! // the challenge id (enrollment is signed with it)
        return try EnrollmentGrant(installationId: installationId, keyId: keyId, sessionId: lastSession,
                                   hardwareStatus: "device_attested", attestationStatus: "verified")
    }

    func renew(_ signed: SignedMessage) async throws -> RenewedGrant {
        try lock.scoped { try renewSync(signed) }
    }

    private func renewSync(_ signed: SignedMessage) throws -> RenewedGrant {
        renewBodies.append(signed.body)
        if let renewalFailure { throw renewalFailure }
        let keyId = Self.keyId(signed.header("signature-input")!)
        lastSession = UUID().uuidString.lowercased()
        return try RenewedGrant(installationId: installationId, keyId: keyId, sessionId: lastSession, ttlSeconds: 600)
    }

    static func keyId(_ input: String) -> String {
        let marker = "keyid=\""
        let start = input.range(of: marker)!.upperBound
        return String(input[start...].prefix(36))
    }
}

/// The consumer's reattestation routes (w220-18): `…/challenge` issues a challenge, `…/submit` answers the assertion.
private final class FakeReattestRoutes: @unchecked Sendable {
    private let lock = NSLock()
    let installationId: String
    var submitStatus = 200
    var submitBody: [String: Any]?
    var retryAfter: Int?
    private(set) var seen: [(url: String, operation: String, body: Data)] = []

    init(installationId: String) { self.installationId = installationId }

    func answer(_ signed: SignedMessage) async throws -> ReattestationAnswer {
        lock.scoped { seen.append((signed.targetURI, signed.header("x-sentomaru-operation") ?? "", signed.body)) }
        if signed.targetURI.hasSuffix("/challenge") {
            let body: [String: Any] = ["challengeId": UUID().uuidString.lowercased(),
                                       "attestationChallenge": Data(repeating: 7, count: 32).base64EncodedString()]
            return ReattestationAnswer(status: 200, body: try JSONSerialization.data(withJSONObject: body))
        }
        let request = try JSONSerialization.jsonObject(with: signed.body) as! [String: Any]
        // A shared vector's body names the ids of whoever reads it: `{challengeId}` and `{installationId}`.
        let templated = submitBody.map { template in
            template.mapValues { value -> Any in
                switch value as? String {
                case "{challengeId}": return request["challengeId"] as! String
                case "{installationId}": return installationId
                default: return value
                }
            }
        }
        let body = templated ?? ["installationId": installationId, "challengeId": request["challengeId"] as! String,
                                  "reattestedAt": "2026-12-21T12:00:00Z", "hardwareStatus": "device_attested",
                                  "attestationStatus": "verified", "attestationReason": "app_assertion",
                                  "buildMatchState": "unsupported", "buildMatchReason": NSNull(),
                                  "appIdentityState": "unknown", "appIdentityReason": "registry_empty", "replayed": false]
        return ReattestationAnswer(status: submitStatus, body: try JSONSerialization.data(withJSONObject: body), retryAfterSeconds: retryAfter)
    }
}

private final class OrderLog: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [String] = []
    func add(_ item: String) { lock.scoped { list.append(item) } }
    var items: [String] { lock.scoped { list } }
}

/// A one-shot async gate a `@Sendable` closure can park on and a test can release later, without a blocking
/// `DispatchSemaphore.wait()` inside an `async` context (unavailable since this toolchain).
private final class ContinuationGate: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Never>?
    private var released = false

    func wait() async {
        await withCheckedContinuation { continuation in
            lock.scoped {
                if released { continuation.resume() } else { self.continuation = continuation }
            }
        }
    }

    func release() {
        lock.scoped {
            released = true
            continuation?.resume()
            continuation = nil
        }
    }
}

final class SentomaruHybridBridgeTests: XCTestCase {
    private let keys = SoftwareKeys()
    private let store = MemoryStore()
    private var appAttest = FakeAppAttest()
    private let server = FakeServer()
    private let clock = TestClock()

    private func bridge() -> SentomaruHybridBridge {
        let keys = keys, store = store, appAttest = appAttest, server = server, clock = clock
        return SentomaruHybridBridge { config in
            let client = SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest,
                                         now: { clock.now() })
            return .init(client: client, enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) })
        }
    }

    private lazy var reattestServer = FakeReattestRoutes(installationId: server.installationId)

    private func bridgeWithReattestation() -> SentomaruHybridBridge {
        let keys = keys, store = store, appAttest = appAttest, server = server, clock = clock, reattestServer = reattestServer
        return SentomaruHybridBridge { config in
            let client = SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest, now: { clock.now() })
            return .init(client: client, enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) },
                         reattest: { try await reattestServer.answer($0) })
        }
    }

    private func reattestConfig(interval: Any? = nil) -> [String: Any] {
        var map = config()
        map["reattestationChallengeUrl"] = "https://api.example.test/v1/acme/shop/hml/reattestations/challenge"
        map["reattestationSubmitUrl"] = "https://api.example.test/v1/acme/shop/hml/reattestations/submit"
        if let interval { map["reattestationMinIntervalSeconds"] = interval }
        return map
    }

    private func call(_ bridge: SentomaruHybridBridge, _ method: String, _ args: [String: Any]? = nil) async -> BridgeReply {
        await withCheckedContinuation { continuation in
            bridge.handle(method, args) { continuation.resume(returning: $0) }
        }
    }

    private func config(renewal: Bool = true) -> [String: Any] {
        var map: [String: Any] = [
            "organization": "acme", "app": "shop", "environment": "hml",
            "enrollmentUrl": "https://api.example.test/v1/acme/shop/hml/installations",
            "allowedHosts": ["api.example.test"], "rotationGracePeriodDays": 7,
        ]
        if renewal { map["renewalUrl"] = "https://api.example.test/v1/acme/shop/hml/sessions" }
        return map
    }

    private func challenge(requiresHardware: Bool = false, strongBox: Bool = false) -> [String: Any] {
        let random = { Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64EncodedString() }
        return ["challenge": ["id": UUID().uuidString.lowercased(), "token": random(),
                              "expiresAtEpochMs": Int64((Date().timeIntervalSince1970 + 300) * 1000),
                              "attestationChallengeB64": random()],
                "strongBox": strongBox, "requiresHardware": requiresHardware]
    }

    private func initialized(renewal: Bool = true) async -> SentomaruHybridBridge {
        let b = bridge()
        let reply = await call(b, "initialize", config(renewal: renewal))
        XCTAssertEqual(reply, .success(nil))
        return b
    }

    // MARK: - Configuration

    func testUnknownAndUnimplementedMethods() async {
        let b = bridge()
        // scaffoldInfo is flutterOnly (contract). Sealed assets are implemented since #840 (SealedBridgeTests).
        for method in ["scaffoldInfo", "nope"] {
            let reply = await call(b, method)
            XCTAssertEqual(reply, .notImplemented, method)
        }
    }

    // Plano 44: iOS has no overlay, injected-touch or known-malware detector. The core checks the screen id as Android does
    // and answers success without doing anything; it works before `initialize` (no client is needed).
    func testScreenMarksAndTheMalwareListAreAcceptedAndIgnored() async {
        let b = bridge()
        var reply = await call(b, "markScreen", ["screen": "checkout"])
        XCTAssertEqual(reply.kind, .success)
        reply = await call(b, "markScreen", ["screen": "checkout", "secure": false])
        XCTAssertEqual(reply.kind, .success)
        for bad: [String: Any] in [[:], ["screen": "Checkout!"], ["screen": String(repeating: "a", count: 33)], ["screen": 1]] {
            reply = await call(b, "markScreen", bad)
            XCTAssertEqual(reply, .failure("ConfigurationError"), "\(bad)")
        }
        reply = await call(b, "markScreen", ["screen": "checkout", "secure": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        reply = await call(b, "unmarkScreen", ["screen": "checkout"])
        XCTAssertEqual(reply.kind, .success)
        reply = await call(b, "updateMalwareList", ["json": "{}", "publicKey": "AP8Q"])
        XCTAssertEqual(reply.kind, .success)
    }

    func testInitializeRefusesWhatAndroidRefuses() async {
        let b = bridge()
        for broken: (String, Any?) in [("organization", nil), ("organization", "  "), ("allowedHosts", [String]()),
                                       ("allowedHosts", [1]), ("rotationGracePeriodDays", true),
                                       ("rotationGracePeriodDays", 0), ("renewalUrl", "https://other.test/sessions"),
                                       ("enrollmentUrl", "http://api.example.test/x")] {
            var args = config()
            args[broken.0] = broken.1
            let reply = await call(b, "initialize", args)
            XCTAssertEqual(reply, .failure("ConfigurationError"), "\(broken)")
        }
        let state = await call(b, "state")
        XCTAssertEqual(state, .failure("NotInitialized"))
    }

    func testInitializeIgnoresAndroidOnlyArguments() async {
        var args = config()
        args["playIntegrityCloudProjectNumber"] = 123
        args["reattestationChallengeUrl"] = "https://api.example.test/c"
        args["reattestationSubmitUrl"] = "https://api.example.test/s"
        args["reattestationMinIntervalSeconds"] = 60
        let reply = await call(bridge(), "initialize", args)
        XCTAssertEqual(reply, .success(nil))
    }

    // MARK: - Revisor A, rodada 2 (médio A): initialize locks allowedHosts/enrollmentUrl/renewalUrl after the first call

    func testSecondInitializeIdenticalToTheFirstIsAllowed() async {
        let b = bridge()
        let first = await call(b, "initialize", config())
        XCTAssertEqual(first, .success(nil))
        let second = await call(b, "initialize", config())
        XCTAssertEqual(second, .success(nil))
    }

    func testSecondInitializeThatShrinksTheAllowlistIsAllowed() async {
        let b = bridge()
        var wide = config()
        wide["allowedHosts"] = ["api.example.test", "other.example.test"]
        let first = await call(b, "initialize", wide)
        XCTAssertEqual(first, .success(nil))
        let second = await call(b, "initialize", config()) // allowedHosts: just ["api.example.test"]
        XCTAssertEqual(second, .success(nil))
    }

    func testSecondInitializeThatWidensTheAllowlistIsRefused() async {
        // the attack this closes: a WebView page (Capacitor/Cordova) calling `initialize` again to add a host it controls.
        let b = await initialized()
        var wider = config()
        wider["allowedHosts"] = ["api.example.test", "attacker.evil.test"]
        let reply = await call(b, "initialize", wider)
        XCTAssertEqual(reply, .failure("ConfigurationError"))
    }

    func testSecondInitializeWithADifferentEnrollmentPathOnAnAllowedHostIsRefused() async {
        let b = await initialized()
        var other = config()
        other["enrollmentUrl"] = "https://api.example.test/v1/attacker/shop/hml/installations"
        let reply = await call(b, "initialize", other)
        XCTAssertEqual(reply, .failure("ConfigurationError"))
    }

    func testSecondInitializeWithADifferentRenewalPathIsRefused() async {
        let b = await initialized()
        var other = config()
        other["renewalUrl"] = "https://api.example.test/v1/acme/shop/hml/sessions-2"
        let reply = await call(b, "initialize", other)
        XCTAssertEqual(reply, .failure("ConfigurationError"))
    }

    func testSecondInitializeThatDropsRenewalUrlIsRefused() async {
        let b = await initialized(renewal: true)
        let reply = await call(b, "initialize", config(renewal: false))
        XCTAssertEqual(reply, .failure("ConfigurationError"))
    }

    func testBeforeInitialize() async {
        let b = bridge()
        for method in ["state", "enroll", "rotate", "sign", "renewSession", "reenrollmentReason"] {
            let reply = await call(b, method, challenge())
            XCTAssertEqual(reply, .failure("NotInitialized"), method)
        }
        let session = await call(b, "sessionId")
        XCTAssertEqual(session, .success(nil))
        let reset = await call(b, "reset")
        XCTAssertEqual(reset, .success(nil))
    }

    // MARK: - Lifecycle

    func testEnrollSignRenewReset() async throws {
        let b = await initialized()
        var reply = await call(b, "state")
        XCTAssertEqual(reply, .success("NotEnrolled"))

        reply = await call(b, "enroll", challenge(strongBox: true)) // strongBox: Android only, ignored
        XCTAssertEqual(reply.kind, .success)
        let grant = try XCTUnwrap(reply.value as? [String: String])
        XCTAssertEqual(grant["hardwareStatus"], "device_attested")
        XCTAssertEqual(grant["attestationStatus"], "verified")
        XCTAssertEqual(grant["installationId"], server.installationId)
        let body = try XCTUnwrap(String(data: server.enrollBodies.first ?? Data(), encoding: .utf8))
        XCTAssertTrue(body.contains("\"attestationFormat\":\"apple-app-attest\""), body)
        XCTAssertTrue(body.contains("\"requiresHardware\":false"), body)

        reply = await call(b, "state")
        XCTAssertEqual(reply, .success("Enrolled"))
        reply = await call(b, "reenrollmentReason")
        XCTAssertEqual(reply, .success(nil))

        reply = await call(b, "sign", ["method": "POST", "targetUri": "https://api.example.test/v1/checkout",
                                       "operation": "checkout", "body": Data("{\"a\":1}".utf8),
                                       "optional": ["x-sentomaru-operation-id": UUID().uuidString.lowercased()]])
        let headers = try XCTUnwrap(reply.value as? [String: String])
        XCTAssertEqual(headers["x-sentomaru-session"], grant["sessionId"])
        XCTAssertEqual(headers["x-sentomaru-operation"], "checkout")
        XCTAssertNotNil(headers["signature"])
        XCTAssertNotNil(headers["content-digest"])
        XCTAssertTrue(headers["signature-input"]?.contains("keyid=\"\(grant["keyId"]!)\"") ?? false)
        XCTAssertNotNil(headers["x-sentomaru-operation-id"])

        reply = await call(b, "renewSession")
        let renewed = try XCTUnwrap(reply.value as? String)
        XCTAssertNotEqual(renewed, grant["sessionId"])
        let renewBody = String(data: server.renewBodies.last ?? Data(), encoding: .utf8) ?? ""
        XCTAssertTrue(renewBody.hasPrefix("{\"appAssertion\":\""), renewBody) // D-09c
        reply = await call(b, "sessionId")
        XCTAssertEqual(reply, .success(renewed))

        reply = await call(b, "reset")
        XCTAssertEqual(reply, .success(nil))
        reply = await call(b, "state")
        XCTAssertEqual(reply, .success("NotEnrolled"))
        XCTAssertEqual(keys.count, 0)
    }

    func testRotateKeepsInstallation() async throws {
        let b = await initialized()
        let first = await call(b, "enroll", challenge())
        let rotated = await call(b, "rotate", challenge())
        let a = try XCTUnwrap(first.value as? [String: String]), c = try XCTUnwrap(rotated.value as? [String: String])
        XCTAssertEqual(a["installationId"], c["installationId"])
        XCTAssertNotEqual(a["keyId"], c["keyId"])
        XCTAssertTrue((String(data: server.enrollBodies.last!, encoding: .utf8) ?? "").contains("\"predecessor\""))
    }

    // `sign` renews a grant near its end first (the D-09c assertion) and signs with the renewed session.
    func testSignRenewsWhenDueThenSignsWithTheNewSession() async throws {
        let b = await initialized()
        let enrolled = await call(b, "enroll", challenge())
        let first = try XCTUnwrap((enrolled.value as? [String: String])?["sessionId"])
        XCTAssertEqual(appAttest.assertions, 0)
        clock.advance(500) // default lifetime 600 s, margin min(120, 600/5): due from 480 s
        let reply = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x", "operation": "o"])
        let headers = try XCTUnwrap(reply.value as? [String: String])
        XCTAssertEqual(appAttest.assertions, 1)
        XCTAssertEqual(server.renewBodies.count, 1)
        XCTAssertTrue((String(data: server.renewBodies.first ?? Data(), encoding: .utf8) ?? "").hasPrefix("{\"appAssertion\":\""))
        XCTAssertNotEqual(server.lastSession, first)
        XCTAssertEqual(headers["x-sentomaru-session"], server.lastSession)
        // Not due again right after: no second assertion.
        _ = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x", "operation": "o"])
        XCTAssertEqual(appAttest.assertions, 1)
    }

    // A failed renewal inside `sign` keeps the current grant and the request is still signed with it.
    func testSignKeepsTheCurrentGrantWhenTheRenewalFails() async throws {
        let b = await initialized()
        let enrolled = await call(b, "enroll", challenge())
        let first = try XCTUnwrap((enrolled.value as? [String: String])?["sessionId"])
        server.renewalFailure = .serverRejected(.UNAVAILABLE)
        clock.advance(500)
        let reply = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x", "operation": "o"])
        let headers = try XCTUnwrap(reply.value as? [String: String])
        XCTAssertEqual(appAttest.assertions, 1, "the renewal was attempted")
        XCTAssertEqual(headers["x-sentomaru-session"], first)
        XCTAssertNotNil(headers["signature"])
    }

    // Contract with the Android hybrid-core `bridgeMessage` (e56901c6c): the code, then ` attestation-reason=<token>`, then
    // ` server-code=<code>` last (parsers anchor it at the end). Additive: the code and the error kind do not change.
    func testServerRejectedMessageCarriesAttestationReasonBeforeServerCode() async {
        let reason = SentomaruError.serverRejected(.INVALID, serverCode: "hardware-not-proven", attestationReason: "app_id_mismatch")
        XCTAssertEqual(SentomaruHybridBridge.bridgeMessage(reason), "ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven")
        XCTAssertEqual(SentomaruHybridBridge.bridgeMessage(.serverRejected(.INVALID, serverCode: "hardware-not-proven")),
                       "ServerRejected:INVALID server-code=hardware-not-proven")
        XCTAssertEqual(SentomaruHybridBridge.bridgeMessage(.serverRejected(.INVALID, attestationReason: "app_id_mismatch")),
                       "ServerRejected:INVALID attestation-reason=app_id_mismatch")
        // an old server (no tokens) and every other error keep the code alone, as before
        XCTAssertEqual(SentomaruHybridBridge.bridgeMessage(.serverRejected(.INVALID)), "ServerRejected:INVALID")
        XCTAssertEqual(SentomaruHybridBridge.bridgeMessage(.hostNotAllowed), "HostNotAllowed")
        XCTAssertEqual(SentomaruHybridBridge.bridgeMessage(.keyUnavailable), "KeyUnavailable")
        // the same parsers the Flutter and React Native sides use
        let message = SentomaruHybridBridge.bridgeMessage(reason)
        XCTAssertNotNil(message.range(of: #"(?:^|\s)attestation-reason=([a-z][a-z0-9_]{2,63})(?=\s|$)"#, options: .regularExpression))
        XCTAssertNotNil(message.range(of: #"(?:^|\s)server-code=([a-z][a-z0-9-]{2,63})$"#, options: .regularExpression))
    }

    func testRefusedEnrollReplyKeepsCodeAndAddsTheTokensToTheMessage() async {
        server.enrollmentFailure = .serverRejected(.INVALID, serverCode: "hardware-not-proven", attestationReason: "app_id_mismatch")
        let b = await initialized()
        let refused = await call(b, "enroll", challenge())
        XCTAssertEqual(refused.kind, .failure)
        XCTAssertEqual(refused.code, "ServerRejected:INVALID")
        XCTAssertEqual(refused.message, "ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven")

        _ = await call(b, "reset") // the refused enrollment left a pending record for its challenge
        server.enrollmentFailure = .serverRejected(.INVALID) // an old server: the message is the code, as before
        let old = await call(b, "enroll", challenge())
        XCTAssertEqual(old.code, "ServerRejected:INVALID")
        XCTAssertEqual(old.message, "ServerRejected:INVALID")
    }

    // Calls run in arrival order, one at a time; a state asked right after an enroll sees it.
    func testCallsRunInArrivalOrder() async throws {
        let b = await initialized()
        let order = OrderLog()
        let done = expectation(description: "both answered")
        done.expectedFulfillmentCount = 2
        b.handle("enroll", challenge()) { reply in order.add("enroll \(reply.kind)"); done.fulfill() }
        b.handle("state", nil) { reply in order.add("state \(reply.value as? String ?? "?")"); done.fulfill() }
        await fulfillment(of: [done], timeout: 5)
        XCTAssertEqual(order.items, ["enroll success", "state Enrolled"])
    }

    func testRequiresHardwareRefusedBeforeAnyKey() async {
        let b = await initialized()
        let reply = await call(b, "enroll", challenge(requiresHardware: true))
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        XCTAssertEqual(keys.generated, 0)
        XCTAssertEqual(appAttest.generatedKeys, 0)
        XCTAssertTrue(server.enrollBodies.isEmpty)
    }

    // The same refusal on `rotate`: no new request key, no new App Attest key, nothing sent.
    func testRotateWithRequiresHardwareCreatesNothing() async {
        let b = await initialized()
        _ = await call(b, "enroll", challenge())
        let keysBefore = keys.generated, attestBefore = appAttest.generatedKeys, sentBefore = server.enrollBodies.count
        let reply = await call(b, "rotate", challenge(requiresHardware: true))
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        XCTAssertEqual(keys.generated, keysBefore)
        XCTAssertEqual(appAttest.generatedKeys, attestBefore)
        XCTAssertEqual(server.enrollBodies.count, sentBefore)
    }

    func testWithoutAppAttestEnrollmentIsUnsupported() async {
        appAttest = FakeAppAttest(supported: false)
        let b = await initialized()
        let reply = await call(b, "enroll", challenge())
        XCTAssertEqual(reply, .failure("Unsupported:APP_ATTEST"))
        XCTAssertEqual(keys.count, 0)
        let state = await call(b, "state")
        XCTAssertEqual(state, .success("NotEnrolled"))
    }

    // Without a Secure Enclave the enrollment is Unsupported:SECURE_ENCLAVE, nothing kept or sent.
    func testWithoutSecureEnclaveEnrollmentIsUnsupported() async {
        let store = store, appAttest = appAttest, server = server
        let b = SentomaruHybridBridge { config in
            .init(client: SentomaruClient(config: config, keys: NoSecureEnclaveKeys(), store: store, appAttest: appAttest),
                  enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) })
        }
        _ = await call(b, "initialize", config())
        let reply = await call(b, "enroll", challenge())
        XCTAssertEqual(reply, .failure("Unsupported:SECURE_ENCLAVE"))
        XCTAssertTrue(server.enrollBodies.isEmpty)
        let state = await call(b, "state")
        XCTAssertEqual(state, .success("NotEnrolled"))
    }

    // An initialize that finishes after the detach keeps nothing.
    func testInitializeAfterDetachKeepsNothing() async {
        let gate = DispatchSemaphore(value: 0)
        let keys = keys, store = store, appAttest = appAttest, server = server
        let b = SentomaruHybridBridge { config in
            gate.wait() // the factory runs until the test detached the bridge
            return .init(client: SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest),
                         enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) })
        }
        let answered = expectation(description: "no reply after detach")
        answered.isInverted = true
        b.handle("initialize", config()) { _ in answered.fulfill() }
        b.detach()
        gate.signal()
        await fulfillment(of: [answered], timeout: 0.5)
        XCTAssertFalse(b.isInitializedForTesting)
    }

    /// Revisor A, rodada 2 (baixo E), the part that is testable without a cancellation token: `withClient` already
    /// refuses a queued-but-not-yet-started enroll after `detach()` (NotInitialized, no key spent, no network call -
    /// `testInitializeAfterDetachKeepsNothing` above proves the same guard for `initialize`). What is NOT guarded is
    /// an enroll already inside its network round trip (past every `isDetached` check) when `detach()` fires: it
    /// cannot be stopped mid-flight without a cancellation token threaded through `SentomaruClient`/`SentomaruTransport`
    /// (out of scope here - a larger SDK change, not a bridge-level fix). What IS already true, and worth proving: it
    /// runs to completion (an App Attest key already spent there is not wasted a second time by a retry believing it
    /// failed) and its reply is dropped by `send`'s own `isDetached` check at the moment it would be delivered, same
    /// as the queued case - a caller never sees a reply for a call it made before a detach it did not cause.
    func testEnrollInFlightWhenDetachFiresCompletesButItsReplyIsDiscarded() async {
        let ready = expectation(description: "enroll reached the wire")
        let proceed = ContinuationGate()
        let keys = keys, store = store, appAttest = appAttest
        let b = SentomaruHybridBridge { config in
            SentomaruHybridBridge.Native(client: SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest),
                enroll: { signed in
                    ready.fulfill() // past every isDetached guard, now "on the wire"
                    await proceed.wait() // held here until the test has called detach()
                    return try EnrollmentGrant(installationId: "install", keyId: signed.header("x-sentomaru-session")!,
                                               sessionId: "session", hardwareStatus: "device_attested", attestationStatus: "verified")
                },
                renew: { _ in throw SentomaruError.cancelled })
        }
        _ = await call(b, "initialize", config())
        let answered = expectation(description: "no reply after detach")
        answered.isInverted = true
        b.handle("enroll", challenge()) { _ in answered.fulfill() }
        await fulfillment(of: [ready], timeout: 0.5)
        XCTAssertTrue(b.isInitializedForTesting) // still attached when the enroll went on the wire
        b.detach()
        proceed.release() // let the in-flight enroll finish (it does: nothing stops it)
        await fulfillment(of: [answered], timeout: 0.5)
        XCTAssertFalse(b.isInitializedForTesting)
    }

    func testMalformedChallengeIsInvalidRequest() async {
        let b = await initialized()
        var args = challenge()
        var map = args["challenge"] as! [String: Any]
        map["attestationChallengeB64"] = "not base64"
        args["challenge"] = map
        let reply = await call(b, "enroll", args)
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        let missing = await call(b, "enroll", ["strongBox": false])
        XCTAssertEqual(missing, .failure("InvalidRequest:PARAMS"))
    }

    func testSignRefusals() async {
        let b = await initialized()
        var reply = await call(b, "sign", ["targetUri": "https://api.example.test/x", "operation": "o"])
        XCTAssertEqual(reply, .failure("InvalidRequest:METHOD"))
        reply = await call(b, "sign", ["method": "GET", "operation": "o"])
        XCTAssertEqual(reply, .failure("InvalidRequest:TARGET_URI"))
        reply = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x"])
        XCTAssertEqual(reply, .failure("InvalidRequest:HEADER_VALUE"))
        reply = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x", "operation": "o",
                                       "optional": ["x-sentomaru-operation-id": 1]])
        XCTAssertEqual(reply, .failure("InvalidRequest:HEADER_VALUE"))
        reply = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x", "operation": "o"])
        XCTAssertEqual(reply, .failure("NotEnrolled"))
        _ = await call(b, "enroll", challenge())
        reply = await call(b, "sign", ["method": "GET", "targetUri": "https://elsewhere.test/x", "operation": "o"])
        XCTAssertEqual(reply, .failure("HostNotAllowed"))
    }

    func testRenewSessionGate() async {
        let unrenewable = await initialized(renewal: false)
        _ = await call(unrenewable, "enroll", challenge())
        var reply = await call(unrenewable, "renewSession")
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        _ = await call(unrenewable, "reset") // same store and scope as the next bridge

        let b = await initialized()
        reply = await call(b, "renewSession")
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS")) // not enrolled
        _ = await call(b, "enroll", challenge())
        server.renewalFailure = .serverRejected(.SUSPENDED)
        reply = await call(b, "renewSession")
        XCTAssertEqual(reply, .failure("ServerRejected:SUSPENDED"))
        reply = await call(b, "renewSession")
        XCTAssertEqual(reply, .failure("RenewalBackoff", details: "ServerRejected:SUSPENDED"))
        // `sign` still signs with the current grant during the backoff.
        reply = await call(b, "sign", ["method": "GET", "targetUri": "https://api.example.test/x", "operation": "o"])
        XCTAssertEqual(reply.kind, .success)
    }

    /// LIFE-02: `renewSession` takes the session the `session-expired` answered; another grant now = `Cancelled`, untouched.
    func testRenewSessionForAnOlderSessionIsCancelledAndTouchesNothing() async {
        let b = await initialized()
        _ = await call(b, "enroll", challenge())
        let current = await call(b, "sessionId").value as? String
        var reply = await call(b, "renewSession", ["expectedSessionId": "dddddddd-eeee-4fff-8000-111111111111"])
        XCTAssertEqual(reply, .failure("Cancelled"))
        let after = await call(b, "sessionId").value as? String
        XCTAssertEqual(after, current)
        reply = await call(b, "renewSession", ["expectedSessionId": 7])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        reply = await call(b, "renewSession", ["expectedSessionId": current as Any])
        XCTAssertEqual(reply.kind, .success)
        reply = await call(b, "renewSession") // without it: as before
        XCTAssertEqual(reply.kind, .success)
    }

    // MARK: - Signals

    // The live collector (a Mac host run under `swift test`): six catalog ids always answered.
    func testCollectSignalsLive() async throws {
        let reply = await call(bridge(), "collectSignals")
        let list = try XCTUnwrap(reply.value as? [[String: Any]])
        XCTAssertEqual(list.count, 6)
        XCTAssertEqual(list.compactMap { $0["source"] as? String }, Array(repeating: "client_observed", count: 6))
    }

    func testCollectSignalsSnapshot() async throws {
        let b = bridge()
        var reply = await call(b, "collectSignalsSnapshot", ["rasp": false])
        var map = try XCTUnwrap(reply.value as? [String: Any])
        XCTAssertEqual((map["observations"] as? [Any])?.count, 6)
        XCTAssertNotNil(map["collectedAt"] as? String)

        reply = await call(b, "collectSignalsSnapshot", ["rasp": true, "expectedSignerDigests": [String(repeating: "a", count: 64)]])
        map = try XCTUnwrap(reply.value as? [String: Any])
        let list = try XCTUnwrap(map["observations"] as? [[String: Any]])
        XCTAssertEqual(list.count, 15)
        // Issue #816: app_debuggable and installer_class are now collected on iOS (unknown on macOS test host); the rest remain unsupported.
        let androidOnly = list.dropFirst(6).filter {
            let id = $0["capabilityId"] as? String
            return id != "app_debuggable" && id != "installer_class"
        }
        XCTAssertEqual(Set(androidOnly.compactMap { $0["state"] as? String }), ["unsupported"])

        reply = await call(b, "collectSignalsSnapshot", ["rasp": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        // A JS number (NSNumber 1 or 0) is not a bool.
        for number in [NSNumber(value: 1), NSNumber(value: 0)] {
            reply = await call(b, "collectSignalsSnapshot", ["rasp": number])
            XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"), "\(number)")
        }
        reply = await call(b, "collectSignalsSnapshot", ["rasp": NSNumber(value: true)])
        XCTAssertEqual(reply.kind, .success)

        // F-07/F-08 parity (#816): optional `session` adds location_mock and call_active last; anything but a bool is refused.
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "session": true])
        map = try XCTUnwrap(reply.value as? [String: Any])
        let withSession = try XCTUnwrap(map["observations"] as? [[String: Any]])
        XCTAssertEqual(withSession.count, 8)
        XCTAssertEqual(withSession.suffix(2).map { $0["capabilityId"] as? String }, ["location_mock", "call_active"])
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "session": NSNumber(value: 1)])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))

        // Plano 44 + #816: optional `screen` adds screen_capture (UNKNOWN with no marked screen, w220-19) and screen_shared before `session`'s
        // location_mock and call_active; `deviceThreat` adds the six Android-only ids, last, as `unsupported` (w226-25; sms_app_untrusted since #914); a `screen` that is
        // not a bool is refused.
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "screen": true, "session": true,
                                                         "deviceThreat": ["riskyAccessibilityPackages": ["com.example.tool"]]])
        map = try XCTUnwrap(reply.value as? [String: Any])
        let withScreen = try XCTUnwrap(map["observations"] as? [[String: Any]])
        XCTAssertEqual(withScreen.count, 16)
        XCTAssertEqual(withScreen.suffix(6).map { $0["state"] as? String }, Array(repeating: "unsupported", count: 6))
        XCTAssertEqual(withScreen.dropLast(6).suffix(4).map { $0["capabilityId"] as? String }, ["screen_capture", "screen_shared", "location_mock", "call_active"])
        XCTAssertEqual(withScreen[6]["state"] as? String, "unknown")
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "screen": NSNull()])
        XCTAssertEqual(((reply.value as? [String: Any])?["observations"] as? [Any])?.count, 6)
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "screen": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
    }

    func testDetachDropsReplies() async throws {
        let b = await initialized()
        b.detach()
        let answered = expectation(description: "no reply after detach")
        answered.isInverted = true
        b.handle("state", nil) { _ in answered.fulfill() }
        await fulfillment(of: [answered], timeout: 0.3)
    }

    // The bridge's own codes carry its own messages; SDK codes carry the code, same as Android's hybrid-core.
    func testMessagesAreTheStableOnes() async {
        let b = bridge()
        let notInit = await call(b, "state")
        XCTAssertEqual(notInit.message, "Sentomaru native client not initialized")
        let config = await call(b, "initialize", ["organization": "x"])
        XCTAssertEqual(config.message, "Invalid or missing Sentomaru configuration")
        XCTAssertEqual(BridgeReply.failure("ServerRejected:SUSPENDED").message, "ServerRejected:SUSPENDED")
        XCTAssertEqual(SentomaruHybridBridge.failure(NSError(domain: "x", code: 1)).message, "Native error")
    }

    // MARK: - Reattestation (w220-18, contract reattestation-v1 1.1)

    func testReattestationBeforeInitializeIsNotInitialized() async {
        let b = bridgeWithReattestation()
        for method in ["reattestationDue", "reattestIfDue", "reattest"] {
            let reply = await call(b, method)
            XCTAssertEqual(reply, .failure("NotInitialized"), method)
        }
    }

    func testReattestationWithoutRoutesIsInvalidRequestParams() async {
        let b = bridgeWithReattestation()
        _ = await call(b, "initialize", config())
        for method in ["reattestationDue", "reattestIfDue", "reattest"] {
            let reply = await call(b, method)
            XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"), method)
        }
    }

    func testReattestationDueIsTrueWithRoutes() async {
        let b = bridgeWithReattestation()
        let r0 = await call(b, "initialize", reattestConfig(interval: 3600))
        XCTAssertEqual(r0, .success(nil))
        let r1 = await call(b, "reattestationDue")
        XCTAssertEqual(r1.value as? Bool, true)
    }

    func testReattestCompletesAndSendsTheTwoSignedSteps() async throws {
        let b = bridgeWithReattestation()
        _ = await call(b, "initialize", reattestConfig())
        _ = await call(b, "enroll", challenge())
        for method in ["reattest", "reattestIfDue"] {
            let reply = await call(b, method, ["strongBox": true]) // strongBox is Android only: ignored
            XCTAssertEqual(reply.kind, .success, method)
            let map = try XCTUnwrap(reply.value as? [String: Any])
            XCTAssertEqual(map["outcome"] as? String, "completed")
            let result = try XCTUnwrap(map["result"] as? [String: Any])
            XCTAssertEqual(result["installationId"] as? String, server.installationId)
            XCTAssertEqual(result["hardwareStatus"] as? String, "device_attested")
            XCTAssertEqual(result["attestationStatus"] as? String, "verified")
            XCTAssertEqual(result["attestationReason"] as? String, "app_assertion")
            XCTAssertEqual(result["buildMatchState"] as? String, "unsupported")
            XCTAssertTrue(result["buildMatchReason"] is NSNull)
            XCTAssertEqual(result["appIdentityReason"] as? String, "registry_empty")
            XCTAssertEqual(result["replayed"] as? Bool, false)
        }
        let seen = reattestServer.seen
        XCTAssertEqual(seen.map(\.operation), ["reattest_challenge", "reattest", "reattest_challenge", "reattest"])
        XCTAssertTrue(seen[0].url.hasSuffix("/reattestations/challenge"))
        XCTAssertTrue(seen[1].url.hasSuffix("/reattestations/submit"))
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: seen[1].body) as? [String: Any])
        XCTAssertEqual(Set(body.keys), ["challengeId", "appAssertion"])
    }

    func testReattestNotNowCarriesTheServersRetryAfter() async throws {
        let b = bridgeWithReattestation()
        _ = await call(b, "initialize", reattestConfig())
        _ = await call(b, "enroll", challenge())
        reattestServer.submitStatus = 429
        reattestServer.submitBody = ["code": "rate-limited"]
        reattestServer.retryAfter = 90
        let first = await call(b, "reattest")
        var map = try XCTUnwrap(first.value as? [String: Any])
        XCTAssertEqual(map["outcome"] as? String, "notNow")
        XCTAssertEqual(map["reason"] as? String, "RATE_LIMITED")
        XCTAssertEqual(map["retryAfterMs"] as? Int, 90_000)
        reattestServer.submitStatus = 503
        reattestServer.retryAfter = nil
        // Inside the Retry-After the SDK answers by itself (w225-3): same reason, no request.
        let held = await call(b, "reattestIfDue")
        map = try XCTUnwrap(held.value as? [String: Any])
        XCTAssertEqual(map["reason"] as? String, "RATE_LIMITED")
        clock.advance(90)
        let second = await call(b, "reattestIfDue")
        map = try XCTUnwrap(second.value as? [String: Any])
        XCTAssertEqual(map["reason"] as? String, "UNAVAILABLE")
        XCTAssertEqual(map["retryAfterMs"] as? Int, 0)
    }

    func testReattestRefusedKeepsTheServersCodeAndStatus() async throws {
        let b = bridgeWithReattestation()
        _ = await call(b, "initialize", reattestConfig())
        _ = await call(b, "enroll", challenge())
        reattestServer.submitStatus = 403
        reattestServer.submitBody = ["code": "reattestation-unsupported"]
        let answered = await call(b, "reattest")
        let map = try XCTUnwrap(answered.value as? [String: Any])
        XCTAssertEqual(map["outcome"] as? String, "refused")
        XCTAssertEqual(map["code"] as? String, "reattestation-unsupported")
        XCTAssertEqual(map["status"] as? Int, 403)
    }

    func testReattestWithoutEnrollmentIsNotEnrolled() async {
        let b = bridgeWithReattestation()
        _ = await call(b, "initialize", reattestConfig())
        let r2 = await call(b, "reattest")
        XCTAssertEqual(r2, .failure("NotEnrolled"))
        XCTAssertTrue(reattestServer.seen.isEmpty)
    }

    func testReattestationRoutesAreCheckedAtInitialize() async {
        let https = "https://api.example.test/v1/acme/shop/hml/reattestations"
        var bad: [[String: Any]] = []
        var onlyOne = config(); onlyOne["reattestationChallengeUrl"] = https + "/challenge"; bad.append(onlyOne)
        var plain = reattestConfig(); plain["reattestationSubmitUrl"] = "http://api.example.test/x"; bad.append(plain)
        var foreign = reattestConfig(); foreign["reattestationSubmitUrl"] = "https://elsewhere.test/x"; bad.append(foreign)
        var blank = reattestConfig(); blank["reattestationChallengeUrl"] = " "; bad.append(blank)
        var typed = reattestConfig(); typed["reattestationChallengeUrl"] = 5; bad.append(typed)
        for interval in [0, -1, 1.5, "60", true] as [Any] { bad.append(reattestConfig(interval: interval)) }
        for map in bad {
            let reply = await call(bridgeWithReattestation(), "initialize", map)
            XCTAssertEqual(reply, .failure("ConfigurationError"), "\(map)")
        }
        let r3 = await call(bridgeWithReattestation(), "initialize", reattestConfig(interval: NSNull()))
        XCTAssertEqual(r3, .success(nil))
    }

    // The routes are part of the `initialize` security lock: injected page content cannot point the next reattestation
    // (a signed request) at another route.
    func testReattestationRoutesAreLockedAfterTheFirstInitialize() async {
        let b = bridgeWithReattestation()
        let r4 = await call(b, "initialize", reattestConfig())
        XCTAssertEqual(r4, .success(nil))
        var other = reattestConfig()
        other["reattestationSubmitUrl"] = "https://api.example.test/v1/acme/shop/hml/reattestations/elsewhere"
        let r5 = await call(b, "initialize", other)
        XCTAssertEqual(r5, .failure("ConfigurationError"))
        let r6 = await call(b, "initialize", config())
        XCTAssertEqual(r6, .failure("ConfigurationError"))
        let r7 = await call(b, "initialize", reattestConfig())
        XCTAssertEqual(r7, .success(nil))
    }

    func testFactoryWithoutAReattestSendAnswersInvalidRequestParams() async {
        let b = await initializedWithRoutesButNoSend()
        let r8 = await call(b, "reattest")
        XCTAssertEqual(r8, .failure("InvalidRequest:PARAMS"))
    }

    private func initializedWithRoutesButNoSend() async -> SentomaruHybridBridge {
        let b = bridge() // its factory gives no reattest send
        let r9 = await call(b, "initialize", reattestConfig())
        XCTAssertEqual(r9, .success(nil))
        return b
    }

    // MARK: - screen_capture and native_hook_indicated (w220-19)

    func testScreenMarkMakesScreenCaptureMeasurable() async throws {
        let b = bridge()
        let r10 = await call(b, "markScreen", ["screen": "checkout", "secure": false])
        XCTAssertEqual(r10.kind, .success)
        defer { SentomaruScreenShield.shared.reset() }
        let reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "screen": true])
        let observations = try XCTUnwrap((reply.value as? [String: Any])?["observations"] as? [[String: Any]])
        let capture = try XCTUnwrap(observations.first { $0["capabilityId"] as? String == "screen_capture" })
        XCTAssertNotNil(capture["state"] as? String)
        let r11 = await call(b, "unmarkScreen", ["screen": "checkout"])
        XCTAssertEqual(r11.kind, .success)
        let r12 = await call(b, "unmarkScreen", ["screen": "Bad id"])
        XCTAssertEqual(r12, .failure("ConfigurationError"))
    }

    func testNativeHookIsOptInAndAskedByName() async throws {
        let b = bridge()
        var reply = await call(b, "collectSignalsSnapshot", ["rasp": false])
        var ids = try XCTUnwrap((reply.value as? [String: Any])?["observations"] as? [[String: Any]]).compactMap { $0["capabilityId"] as? String }
        XCTAssertFalse(ids.contains("native_hook_indicated"))
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "nativeHook": true])
        let observations = try XCTUnwrap((reply.value as? [String: Any])?["observations"] as? [[String: Any]])
        ids = observations.compactMap { $0["capabilityId"] as? String }
        XCTAssertEqual(ids.filter { $0 == "native_hook_indicated" }.count, 1)
        let hook = try XCTUnwrap(observations.first { $0["capabilityId"] as? String == "native_hook_indicated" })
        XCTAssertEqual(hook["source"] as? String, "client_observed")
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "nativeHook": NSNull()])
        XCTAssertFalse(try XCTUnwrap((reply.value as? [String: Any])?["observations"] as? [[String: Any]]).contains { $0["capabilityId"] as? String == "native_hook_indicated" })
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "nativeHook": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
    }

    // w226-25: `deviceThreatIos` of the shared vectors. Asked for, every id is `unsupported`; not asked, absent.
    func testDeviceThreatFollowsTheSharedVectors() async throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = root.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vector = try XCTUnwrap(json["deviceThreatIos"] as? [String: Any])
        let expected = try XCTUnwrap(vector["observations"] as? [[String: Any]])
        let ids = expected.compactMap { $0["capabilityId"] as? String }
        XCTAssertEqual(ids.count, 6) // #914 (catalog 1.27.0): sms_app_untrusted
        let b = bridge()
        for request in try XCTUnwrap(vector["requests"] as? [[String: Any]]) {
            let name = request["name"] as? String ?? "?", expect = request["expect"] as? String
            let reply = await call(b, "collectSignalsSnapshot", try XCTUnwrap(request["args"] as? [String: Any], name))
            if expect == "ConfigurationError" {
                XCTAssertEqual(reply, .failure("ConfigurationError"), name)
                continue
            }
            let map = try XCTUnwrap(reply.value as? [String: Any], name)
            let group = try XCTUnwrap(map["observations"] as? [[String: Any]], name)
                .filter { ids.contains($0["capabilityId"] as? String ?? "") }
            guard expect == "unsupported" else {
                XCTAssertTrue(group.isEmpty, name)
                continue
            }
            // Everything but the clock is the vector's.
            XCTAssertEqual(group.map { $0.filter { $0.key != "observedAt" } as NSDictionary },
                           expected.map { $0.filter { $0.key != "observedAt" } as NSDictionary }, name)
        }
    }

    // Plan 44 (F1-6): `virtualizedIos` of the shared vectors. Asked for, `app_virtualized` is `unsupported`; not asked, absent.
    func testVirtualizedFollowsTheSharedVectors() async throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = root.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vector = try XCTUnwrap(json["virtualizedIos"] as? [String: Any])
        let expected = try XCTUnwrap(vector["observations"] as? [[String: Any]])
        let b = bridge()
        for request in try XCTUnwrap(vector["requests"] as? [[String: Any]]) {
            let name = request["name"] as? String ?? "?", expect = request["expect"] as? String
            let reply = await call(b, "collectSignalsSnapshot", try XCTUnwrap(request["args"] as? [String: Any], name))
            if expect == "InvalidRequest:PARAMS" {
                XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"), name)
                continue
            }
            let map = try XCTUnwrap(reply.value as? [String: Any], name)
            let found = try XCTUnwrap(map["observations"] as? [[String: Any]], name)
                .filter { $0["capabilityId"] as? String == "app_virtualized" }
            XCTAssertEqual(found.map { $0.filter { $0.key != "observedAt" } as NSDictionary },
                           expect == "unsupported" ? expected.map { $0.filter { $0.key != "observedAt" } as NSDictionary } : [], name)
        }
    }

    // The vectors of contracts/sdk/hybrid-bridge-v1-vectors.json (`reattestationReplies`, read by the Dart plugin and the KMP
    // facade too): each answer of the submit route and the reply the core sends for it.
    func testTheSharedVectorsGiveTheSameReplies() async throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = root.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vectors = try XCTUnwrap(json["reattestationReplies"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(vectors.count, 11)
        for vector in vectors {
            let name = vector["name"] as? String ?? "?"
            let served = try XCTUnwrap(vector["serverAnswer"] as? [String: Any], name)
            reattestServer.submitStatus = try XCTUnwrap(served["status"] as? Int, name)
            reattestServer.retryAfter = served["retryAfterSeconds"] as? Int
            reattestServer.submitBody = served["body"] as? [String: Any]
            let b = bridgeWithReattestation()
            _ = await call(b, "initialize", reattestConfig())
            _ = await call(b, "enroll", challenge())
            let answered = await call(b, "reattest")
            XCTAssertEqual(answered.kind, .success, name)
            var expected = try XCTUnwrap(vector["reply"] as? [String: Any], name)
            if var result = expected["result"] as? [String: Any] {
                let sent = try XCTUnwrap(answered.value as? [String: Any], name)
                let got = try XCTUnwrap(sent["result"] as? [String: Any], name)
                result = result.mapValues { value in
                    switch value as? String {
                    case "{challengeId}": return got["challengeId"] as Any
                    case "{installationId}": return server.installationId
                    default: return value
                    }
                }
                expected["result"] = result
            }
            let actual = try XCTUnwrap(answered.value as? [String: Any], name)
            XCTAssertTrue(NSDictionary(dictionary: actual).isEqual(to: expected), "\(name): \(actual) != \(expected)")
            _ = await call(b, "reset")
        }
    }
}
