import CryptoKit
import Flutter
import Foundation
#if canImport(Sentomaru)
import Sentomaru
#endif
@testable import sentomaru_flutter
import XCTest

// D-10b: unit tests of the iOS side of the plugin (method channel bridge over the Swift SDK of sdk/ios). They run on
// the simulator, which has neither the Secure Enclave nor App Attest: the SDK client is built with software keys, an
// in-memory store, a fake App Attest and a fake server (`send`), like `swift test` in sdk/ios. The real objects
// (Secure Enclave, data protection Keychain, DCAppAttestService, URLSession transport) are only proven on a device.

private final class SoftwareKeys: InstallationKeys, @unchecked Sendable {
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

private final class MemoryStore: InstallationStore, @unchecked Sendable {
    private let lock = NSLock()
    private var record: InstallationRecord?

    func read() throws -> InstallationRecord? { lock.lock(); defer { lock.unlock() }; return record }
    func write(_ record: InstallationRecord?) throws { lock.lock(); defer { lock.unlock() }; self.record = record }
}

extension NSLock {
    /// Synchronous scope (NSLock.lock is unavailable from async contexts in Swift 6).
    func scoped<T>(_ body: () throws -> T) rethrows -> T { lock(); defer { unlock() }; return try body() }
}

private final class FakeAppAttest: AppAttestService, @unchecked Sendable {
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
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var offset: TimeInterval = 0
    func now() -> Date { lock.scoped { Date().addingTimeInterval(offset) } }
    func advance(_ seconds: TimeInterval) { lock.scoped { offset += seconds } }
}

/// The consumer backend stand-in: answers enrollments with a grant for the challenge and renewals with a new session.
private final class FakeServer: @unchecked Sendable {
    private let lock = NSLock()
    let installationId = UUID().uuidString.lowercased()
    var renewalFailure: SentomaruError?
    private(set) var enrollBodies: [Data] = []
    private(set) var renewBodies: [Data] = []
    private(set) var lastSession = UUID().uuidString.lowercased()

    func enroll(_ signed: SignedMessage) async throws -> EnrollmentGrant {
        try lock.scoped { try enrollSync(signed) }
    }

    private func enrollSync(_ signed: SignedMessage) throws -> EnrollmentGrant {
        enrollBodies.append(signed.body)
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
        let body = submitBody ?? ["installationId": installationId, "challengeId": request["challengeId"] as! String,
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

final class SentomaruFlutterBridgeTests: XCTestCase {
    private let keys = SoftwareKeys()
    private let store = MemoryStore()
    private var appAttest = FakeAppAttest()
    private let server = FakeServer()
    private let clock = TestClock()

    private func bridge() -> SentomaruFlutterBridge {
        let keys = keys, store = store, appAttest = appAttest, server = server, clock = clock
        return SentomaruFlutterBridge { config in
            let client = SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest,
                                         now: { clock.now() })
            return .init(client: client, enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) })
        }
    }

    private lazy var reattestServer = FakeReattestRoutes(installationId: server.installationId)

    private func bridgeWithReattestation() -> SentomaruFlutterBridge {
        let keys = keys, store = store, appAttest = appAttest, server = server, clock = clock, reattestServer = reattestServer
        return SentomaruFlutterBridge { config in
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

    private func call(_ bridge: SentomaruFlutterBridge, _ method: String, _ args: [String: Any]? = nil) async -> BridgeReply {
        await withCheckedContinuation { continuation in
            bridge.handle(method, args) { continuation.resume(returning: $0) }
        }
    }

    private func config(renewal: Bool = true) -> [String: Any] {
        var map: [String: Any] = [
            "organization": "ebees", "app": "exampleapp", "environment": "hml",
            "enrollmentUrl": "https://api.example.test/v1/ebees/exampleapp/hml/installations",
            "allowedHosts": ["api.example.test"], "rotationGracePeriodDays": 7,
        ]
        if renewal { map["renewalUrl"] = "https://api.example.test/v1/ebees/exampleapp/hml/sessions" }
        return map
    }

    private func challenge(requiresHardware: Bool = false, strongBox: Bool = false) -> [String: Any] {
        let random = { Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64EncodedString() }
        return ["challenge": ["id": UUID().uuidString.lowercased(), "token": random(),
                              "expiresAtEpochMs": Int64((Date().timeIntervalSince1970 + 300) * 1000),
                              "attestationChallengeB64": random()],
                "strongBox": strongBox, "requiresHardware": requiresHardware]
    }

    private func initialized(renewal: Bool = true) async -> SentomaruFlutterBridge {
        let b = bridge()
        let reply = await call(b, "initialize", config(renewal: renewal))
        XCTAssertEqual(reply, .success(nil))
        return b
    }

    // MARK: - Device threats on iOS (plan 44 F1.6)

    func testDeviceThreatIsAnsweredUnsupportedNeverClean() async throws {
        let b = SentomaruFlutterBridge()
        let ids = ["a11y_risk", "overlay", "ime_untrusted", "synthetic_input", "known_malware", "sms_app_untrusted"]
        let catalogFile = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../../../contracts/sdk/signals-catalog-v1.json").standardized
        let catalog = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: catalogFile)) as? [String: Any])
        let entries = try XCTUnwrap(catalog["capabilities"] as? [[String: Any]])
        // Both paths of the bridge: with `screen` the collection runs on the main thread.
        for args: [String: Any] in [["deviceThreat": [String: Any]()], ["deviceThreat": [String: Any](), "screen": true]] {
            let reply = await call(b, "collectSignalsSnapshot", args)
            let map = try XCTUnwrap(reply.value as? [String: Any])
            let observations = try XCTUnwrap(map["observations"] as? [[String: Any]])
            for id in ids {
                let observation = try XCTUnwrap(observations.first { $0["capabilityId"] as? String == id }, id)
                XCTAssertEqual(observation["state"] as? String, "unsupported", id)
                XCTAssertEqual(observation["version"] as? String,
                               entries.first { $0["capabilityId"] as? String == id }?["version"] as? String, id)
            }
            XCTAssertEqual(Set(observations.compactMap { $0["capabilityId"] as? String }).count, observations.count)
        }
        // Not asked: none of the six.
        let reply = await call(b, "collectSignalsSnapshot", [:])
        let map = try XCTUnwrap(reply.value as? [String: Any])
        let observed = try XCTUnwrap(map["observations"] as? [[String: Any]]).compactMap { $0["capabilityId"] as? String }
        XCTAssertTrue(Set(observed).isDisjoint(with: ids))
    }

    // Plan 44 (F1-6): the shared vector `virtualizedIos`. Asked for, `app_virtualized` is `unsupported`; not asked, absent.
    func testVirtualizedFollowsTheSharedVectors() async throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../../../contracts/sdk/hybrid-bridge-v1-vectors.json").standardized
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vector = try XCTUnwrap(json["virtualizedIos"] as? [String: Any])
        let b = SentomaruFlutterBridge()
        for request in try XCTUnwrap(vector["requests"] as? [[String: Any]]) {
            let name = request["name"] as? String ?? "?", expect = try XCTUnwrap(request["expect"] as? String, name)
            let reply = await call(b, "collectSignalsSnapshot", try XCTUnwrap(request["args"] as? [String: Any], name))
            if expect == "InvalidRequest:PARAMS" {
                XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"), name)
                continue
            }
            let map = try XCTUnwrap(reply.value as? [String: Any], name)
            let states = try XCTUnwrap(map["observations"] as? [[String: Any]], name)
                .filter { $0["capabilityId"] as? String == "app_virtualized" }.map { $0["state"] as? String }
            XCTAssertEqual(states, expect == "unsupported" ? ["unsupported"] : [], name)
        }
    }

    // w226-25: the shared vector `deviceThreatIos`, read by the other three iOS layers too.
    func testDeviceThreatFollowsTheSharedVectors() async throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../../../contracts/sdk/hybrid-bridge-v1-vectors.json").standardized
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vector = try XCTUnwrap(json["deviceThreatIos"] as? [String: Any])
        let ids = try XCTUnwrap(vector["observations"] as? [[String: Any]]).compactMap { $0["capabilityId"] as? String }
        XCTAssertEqual(ids.count, 6) // #914 (catalog 1.27.0): sms_app_untrusted
        let b = SentomaruFlutterBridge()
        for request in try XCTUnwrap(vector["requests"] as? [[String: Any]]) {
            let name = request["name"] as? String ?? "?", expect = try XCTUnwrap(request["expect"] as? String, name)
            let reply = await call(b, "collectSignalsSnapshot", try XCTUnwrap(request["args"] as? [String: Any], name))
            if expect == "ConfigurationError" {
                XCTAssertEqual(reply, .failure("ConfigurationError"), name)
                continue
            }
            let map = try XCTUnwrap(reply.value as? [String: Any], name)
            let states = try XCTUnwrap(map["observations"] as? [[String: Any]], name)
                .filter { ids.contains($0["capabilityId"] as? String ?? "") }.map { $0["state"] as? String }
            XCTAssertEqual(states, expect == "absent" ? [] : Array(repeating: "unsupported", count: ids.count), name)
        }
    }

    // MARK: - Sealed assets (#753)

    /// A flat bundle (iOS layout) with the flutter case of the shared vectors at `assets/sentomaru/sealed/`, its
    /// `CFBundleIdentifier` and `CFBundleVersion` the vector's package and versionCode, as `sentomaru seal-ios --flutter` writes it.
    private func sealedBundle(versionOffset: Int = 0, plainCopy: Data? = nil) throws -> (Bundle, [String: Any]) {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../../../contracts/devsecops/sealed-v1-vectors.json").standardized
        let vectors = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: root)) as? [String: Any])
        let vector = try XCTUnwrap((vectors["cases"] as? [[String: Any]])?.first { $0["name"] as? String == "flutter-asset-without-strings" })
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sealed-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("assets/sentomaru/sealed"), withIntermediateDirectories: true)
        let info: [String: Any] = ["CFBundleIdentifier": vector["package"] as! String,
                                   "CFBundleVersion": String((vector["versionCode"] as! Int) + versionOffset)]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: dir.appendingPathComponent("Info.plist"))
        let header = vector["header"] as! [String: Any]
        try Self.hex(header["sealedHex"] as! String).write(to: dir.appendingPathComponent(header["entry"] as! String))
        for file in vector["files"] as! [[String: Any]] {
            try Self.hex(file["sealedHex"] as! String).write(to: dir.appendingPathComponent(file["sealedEntry"] as! String))
        }
        if let plainCopy {
            let flutter = dir.appendingPathComponent("Frameworks/App.framework/flutter_assets/assets/dados")
            try FileManager.default.createDirectory(at: flutter, withIntermediateDirectories: true)
            try plainCopy.write(to: flutter.appendingPathComponent("plain.bin"))
        }
        return (try XCTUnwrap(Bundle(url: dir)), vector)
    }

    private static func hex(_ text: String) -> Data {
        var out = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    func testSealedLoadOpensWhatSealIosWrote() async throws {
        let (bundle, vector) = try sealedBundle()
        let b = SentomaruFlutterBridge(sealedBundle: bundle)
        let file = (vector["files"] as! [[String: Any]]).first { $0["flutterKey"] != nil }!
        let reply = await call(b, "sealedLoad", ["key": file["flutterKey"] as! String])
        XCTAssertEqual(reply, .success(Self.hex(file["plainHex"] as! String)))
        // Sealed without a strings file: `string` is not-sealed, as on Android.
        let string = await call(b, "sealedString", ["key": "k"])
        XCTAssertEqual(string, .failure("not-sealed"))
        let absent = await call(b, "sealedLoad", ["key": "assets/dados/ausente.bin"])
        XCTAssertEqual(absent, .failure("not-sealed"))
    }

    func testSealedLoadWithAnotherBundleVersionIsIntegrity() async throws {
        let (bundle, vector) = try sealedBundle(versionOffset: 1)
        let file = (vector["files"] as! [[String: Any]]).first { $0["flutterKey"] != nil }!
        let reply = await call(SentomaruFlutterBridge(sealedBundle: bundle), "sealedLoad", ["key": file["flutterKey"] as! String])
        XCTAssertEqual(reply, .failure("integrity"))
    }

    func testSealedArgumentsAreCheckedBeforeTheReader() async throws {
        let b = SentomaruFlutterBridge(sealedBundle: try sealedBundle().0)
        for key in ["", "/abs", "a//b", "../x", "a/.."] {
            let reply = await call(b, "sealedLoad", ["key": key])
            XCTAssertEqual(reply, .failure("InvalidArgument"), key)
        }
        let config = await call(b, "sealedConfigure", ["allowPlainFallback": "sim"])
        XCTAssertEqual(config, .failure("InvalidArgument"))
        let ok = await call(b, "sealedConfigure", ["allowPlainFallback": false, "plainStringsKey": NSNull()])
        XCTAssertEqual(ok, .success(nil))
    }

    func testABundleWithoutTheIosBindingIsNotSealed() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("plain-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "br.com.ebees.x", "CFBundleVersion": "1.2.3"],
                                           format: .xml, options: 0).write(to: dir.appendingPathComponent("Info.plist"))
        let reply = await call(SentomaruFlutterBridge(sealedBundle: try XCTUnwrap(Bundle(url: dir))), "sealedLoad", ["key": "assets/x.bin"])
        XCTAssertEqual(reply, .failure("not-sealed"))
    }

    // MARK: - Configuration

    func testScaffoldAndUnknownMethods() async {
        let b = bridge()
        let scaffold = await call(b, "scaffoldInfo")
        XCTAssertEqual(scaffold, .success("sentomaru_flutter:0.0.1"))
        // Reattestation is implemented on iOS since w220-18; only unknown names stay unimplemented.
        for method in ["nope"] {
            let reply = await call(b, method)
            XCTAssertEqual(reply, .notImplemented, method)
        }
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

    // M2 (R): `sign` renews a grant near its end first (J-04r + D-09c assertion) and signs with the renewed session.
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

    // M2 (R): a failed renewal inside `sign` keeps the current grant and the request is still signed with it.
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

    // N1 (R): calls run in arrival order, one at a time; a state asked right after an enroll sees it.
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

    // M2 (R): the same refusal on `rotate`: no new request key, no new App Attest key, nothing sent.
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

    // N4 (conferência da R): without a Secure Enclave the enrollment is Unsupported:SECURE_ENCLAVE, nothing kept or sent.
    func testWithoutSecureEnclaveEnrollmentIsUnsupported() async {
        let store = store, appAttest = appAttest, server = server
        let b = SentomaruFlutterBridge { config in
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

    // N1 (conferência da R): an initialize that finishes after the detach keeps nothing.
    func testInitializeAfterDetachKeepsNothing() async {
        let gate = DispatchSemaphore(value: 0)
        let keys = keys, store = store, appAttest = appAttest, server = server
        let b = SentomaruFlutterBridge { config in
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

    /// LIFE-02: `renewSession` takes the session the `session-expired` answered. Another grant now = `Cancelled` and
    /// nothing is sent; the current one renews; without the argument the behaviour is the old one.
    func testRenewSessionExpectedSessionId() async throws {
        let b = await initialized()
        _ = await call(b, "enroll", challenge())
        let idReply = await call(b, "sessionId")
        let current = try XCTUnwrap(idReply.value as? String)
        let sent = server.renewBodies.count
        var reply = await call(b, "renewSession", ["expectedSessionId": "dddddddd-eeee-4fff-8000-111111111111"])
        XCTAssertEqual(reply, .failure("Cancelled"))
        XCTAssertEqual(server.renewBodies.count, sent, "nothing was sent")
        reply = await call(b, "sessionId")
        XCTAssertEqual(reply, .success(current), "the grant was not touched")
        reply = await call(b, "renewSession", ["expectedSessionId": 7]) // not a string: refused, not ignored
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        XCTAssertEqual(server.renewBodies.count, sent)
        reply = await call(b, "renewSession", ["expectedSessionId": current])
        let renewed = try XCTUnwrap(reply.value as? String)
        XCTAssertNotEqual(renewed, current)
        XCTAssertEqual(server.renewBodies.count, sent + 1)
        reply = await call(b, "renewSession") // absent: as before
        XCTAssertEqual(reply.kind, .success)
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

    // MARK: - Signals (D-10e)

    /// A clean device as the SDK's collector sees it, at a fixed instant (2026-10-29T12:00:00Z).
    private func signalsBridge(_ runtime: SignalsEnvironment.Runtime = .device) -> SentomaruFlutterBridge {
        let environment = SignalsEnvironment(runtime: runtime, isTraced: { false }, fileExists: { _ in false },
                                             canWriteOutsideSandbox: { false }, loadedImages: { [] }, platform: "ios",
                                             osVersion: { "27.0.0" })
        return SentomaruFlutterBridge(signals: SignalsCollector(environment: environment,
                                                                now: { Date(timeIntervalSince1970: 1_793_275_200) }))
    }

    func testCollectSignalsGivesTheSixCatalogIdsWithoutInitialize() async throws {
        let reply = await call(signalsBridge(), "collectSignals")
        XCTAssertEqual(reply.kind, .success)
        let list = try XCTUnwrap(reply.value as? [[String: Any]])
        XCTAssertEqual(list.compactMap { $0["capabilityId"] as? String },
                       ["debug_attached", "emulator_detected", "root_indicated", "app_signing_digest", "installer_source", "os_version"])
        XCTAssertEqual(list.compactMap { $0["state"] as? String },
                       ["not_detected", "not_detected", "not_detected", "unsupported", "unknown", "detected"])
        let os = try XCTUnwrap(list.last)
        XCTAssertEqual(os["version"] as? String, "1.0.0")
        XCTAssertEqual(os["source"] as? String, "client_observed")
        XCTAssertEqual(os["observedAt"] as? String, "2026-10-29T12:00:00.000Z")
        XCTAssertEqual(os["data"] as? [String: String], ["platform": "ios", "release": "27.0.0"])
    }

    func testCollectSignalsOnTheSimulatorRuntime() async throws {
        let reply = await call(signalsBridge(.simulator), "collectSignals")
        let list = try XCTUnwrap(reply.value as? [[String: Any]])
        XCTAssertEqual(list[1]["state"] as? String, "detected") // emulator_detected
        XCTAssertEqual(list[2]["state"] as? String, "unknown") // root_indicated: never checked on the simulator
    }

    /// The live collector of this test run (a simulator build): answers, emulator detected.
    func testCollectSignalsLive() async throws {
        let reply = await call(bridge(), "collectSignals")
        let list = try XCTUnwrap(reply.value as? [[String: Any]])
        XCTAssertEqual(list.count, 6)
        #if targetEnvironment(simulator)
        XCTAssertEqual(list[1]["state"] as? String, "detected")
        #endif
    }

    func testCollectSignalsSnapshot() async throws {
        let b = signalsBridge()
        var reply = await call(b, "collectSignalsSnapshot", ["rasp": false])
        var map = try XCTUnwrap(reply.value as? [String: Any])
        XCTAssertEqual(map["collectedAt"] as? String, "2026-10-29T12:00:00.000Z")
        XCTAssertEqual(map["durationMs"] as? Int, 0)
        XCTAssertEqual((map["observations"] as? [Any])?.count, 6)

        reply = await call(b, "collectSignalsSnapshot", ["rasp": true, "expectedSignerDigests": [String(repeating: "a", count: 64)]])
        map = try XCTUnwrap(reply.value as? [String: Any])
        let list = try XCTUnwrap(map["observations"] as? [[String: Any]])
        // 6 default + 6 D-05 (with real app_debuggable) + 3 D-12c (with real installer_class) + 5 iOS RASP/integrity (native_instrumentation, binary_integrity, jailbreak_artifacts, dyld_injection, bundle_integrity)
        XCTAssertEqual(list.count, 20)
        let byId = Dictionary(uniqueKeysWithValues: list.compactMap { o -> (String, String)? in
            guard let id = o["capabilityId"] as? String, let state = o["state"] as? String else { return nil }
            return (id, state)
        })
        for iosId in ["app_debuggable", "installer_class", "native_instrumentation", "binary_integrity", "jailbreak_artifacts", "dyld_injection", "bundle_integrity"] {
            XCTAssertNotNil(byId[iosId], "missing iOS signal \(iosId)")
            XCTAssertNotEqual(byId[iosId], "unsupported", "\(iosId) must be collected on iOS")
        }

        // #816: a malformed bundle reference is refused; a well-formed one is accepted.
        for bad: [String: Any] in [["expectedBundleId": ""], ["expectedBundleId": "a b"], ["expectedBundleId": 7],
                                   ["expectedTeamId": "abcde12345"], ["expectedTeamId": "ABC"]] {
            reply = await call(b, "collectSignalsSnapshot", ["rasp": true].merging(bad) { $1 })
            XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"), "\(bad)")
        }
        reply = await call(b, "collectSignalsSnapshot", ["rasp": true, "expectedBundleId": "br.com.ebees.app", "expectedTeamId": "ABCDE12345"])
        XCTAssertEqual(reply.kind, .success)
        XCTAssertEqual(SentomaruFlutterBridge.bundleExpected(["expectedBundleId": "br.com.ebees.app", "expectedTeamId": "ABCDE12345"]),
                       SentomaruBundleIntegrity.Expected(bundleId: "br.com.ebees.app", teamId: "ABCDE12345"))
        XCTAssertEqual(SentomaruFlutterBridge.bundleExpected([:]), SentomaruBundleIntegrity.Expected())
        XCTAssertNil(SentomaruFlutterBridge.bundleExpected(["expectedTeamId": NSNumber(value: 1)]))

        reply = await call(b, "collectSignalsSnapshot", ["rasp": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        // Review R N1: a Dart int (NSNumber 1 or 0) is not a bool.
        for number in [NSNumber(value: 1), NSNumber(value: 0)] {
            reply = await call(b, "collectSignalsSnapshot", ["rasp": number])
            XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"), "\(number)")
        }
        reply = await call(b, "collectSignalsSnapshot", ["rasp": NSNumber(value: true)])
        XCTAssertEqual(reply.kind, .success)
    }

    func testDetachDropsReplies() async throws {
        let b = await initialized()
        b.detach()
        let answered = expectation(description: "no reply after detach")
        answered.isInverted = true
        b.handle("state", nil) { _ in answered.fulfill() }
        await fulfillment(of: [answered], timeout: 0.3)
    }

    // MARK: - Flutter glue

    // M2 (R): the FlutterResult is called on the main thread, with the Android code and message.
    @MainActor
    func testHandleAnswersOnTheMainThread() async {
        let plugin = SentomaruFlutterPlugin(bridge: bridge())
        let answered = expectation(description: "answered")
        plugin.handle(FlutterMethodCall(methodName: "state", arguments: nil)) { value in
            XCTAssertTrue(Thread.isMainThread)
            let error = value as? FlutterError
            XCTAssertEqual(error?.code, "NotInitialized")
            XCTAssertEqual(error?.message, "Sentomaru native client not initialized")
            answered.fulfill()
        }
        await fulfillment(of: [answered], timeout: 5)
    }

    // N3 (R): the plugin's own codes carry the Android messages; SDK codes carry the code.
    func testMessagesAreTheAndroidOnes() async {
        let b = bridge()
        let notInit = await call(b, "state")
        XCTAssertEqual(notInit.message, "Sentomaru native client not initialized")
        let config = await call(b, "initialize", ["organization": "x"])
        XCTAssertEqual(config.message, "Invalid or missing Sentomaru configuration")
        XCTAssertEqual(BridgeReply.failure("ServerRejected:SUSPENDED").message, "ServerRejected:SUSPENDED")
        XCTAssertEqual(SentomaruFlutterBridge.failure(NSError(domain: "x", code: 1)).message, "Native error")
    }

    func testFlutterValues() {
        let failure = SentomaruFlutterPlugin.resultValue(.failure("RenewalBackoff", details: "ServerRejected:SUSPENDED")) as? FlutterError
        XCTAssertEqual(failure?.code, "RenewalBackoff")
        XCTAssertEqual(failure?.message, "RenewalBackoff")
        XCTAssertEqual(failure?.details as? String, "ServerRejected:SUSPENDED")
        XCTAssertTrue((SentomaruFlutterPlugin.resultValue(.notImplemented) as AnyObject) === (FlutterMethodNotImplemented as AnyObject))
        XCTAssertEqual(SentomaruFlutterPlugin.resultValue(.success("x")) as? String, "x")

        let bytes = Data([1, 2, 3])
        let args = SentomaruFlutterPlugin.arguments(["body": FlutterStandardTypedData(bytes: bytes), "method": "POST"])
        XCTAssertEqual(args?["body"] as? Data, bytes)
        XCTAssertEqual(args?["method"] as? String, "POST")
        XCTAssertNil(SentomaruFlutterPlugin.arguments(nil))
    }

    // MARK: - D-25 / D-26 / D-27 (iOS bridge slices; run on the simulator, which has no Secure Enclave: software stand-ins)

    /// Test-only transaction key (the production one needs the Secure Enclave and a biometric prompt).
    private final class SoftwareTransactionKeys: TransactionKeys, @unchecked Sendable {
        private let lock = NSLock()
        private var keys: [String: P256.Signing.PrivateKey] = [:]
        var failure: TransactionError?
        func exists(_ alias: String) throws -> Bool { lock.scoped { keys[alias] != nil } }
        func generate(_ alias: String, biometricOnly: Bool) throws -> Data {
            lock.scoped {
                let key = P256.Signing.PrivateKey()
                keys[alias] = key
                return key.publicKey.derRepresentation
            }
        }
        func promote(_ staged: String, to alias: String) throws {
            try lock.scoped {
                guard let key = keys[staged] else { throw TransactionError.notEnrolled }
                keys[alias] = key
                keys[staged] = nil
            }
        }
        func sign(_ alias: String, _ bytes: Data, reason: String) throws -> Data {
            try lock.scoped {
                if let failure { throw failure }
                guard let key = keys[alias] else { throw TransactionError.notEnrolled }
                return try key.signature(for: bytes).rawRepresentation
            }
        }
        func delete(_ alias: String) throws { lock.scoped { keys[alias] = nil } }
        func publicKey(_ alias: String) -> Data? { lock.scoped { keys[alias]?.publicKey.derRepresentation } }
    }

    private final class FakeConfirmation: TransactionConfirming, OperationSummaryConfirming, @unchecked Sendable {
        private let lock = NSLock()
        let outcome: ConfirmationOutcome
        private(set) var seenSummary: TransactionSummary?
        private(set) var seenOperation: OperationSummary?
        let seenTexts: ConfirmationTexts

        init(outcome: ConfirmationOutcome, texts: ConfirmationTexts) {
            self.outcome = outcome
            self.seenTexts = texts
        }

        func confirm(_ summary: TransactionSummary) async -> ConfirmationOutcome {
            lock.scoped { seenSummary = summary }
            return outcome
        }

        func confirm(_ summary: OperationSummary) async -> ConfirmationOutcome {
            lock.scoped { seenOperation = summary }
            return outcome
        }
    }

    private func transactionBridge(
        _ txKeys: SoftwareTransactionKeys,
        confirmation: @escaping @Sendable (ConfirmationTexts) async -> SentomaruFlutterBridge.ConfirmationScreenPort? = SentomaruFlutterBridge.liveConfirmation
    ) -> SentomaruFlutterBridge {
        let keys = keys, store = store, appAttest = appAttest, server = server, clock = clock
        return SentomaruFlutterBridge(factory: { config in
            let client = SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest, now: { clock.now() },
                                         offlineStore: MemoryOfflineStore(), offlineClocks: .live)
            return .init(client: client, enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) })
        }, transactionKeys: { txKeys }, transactionConfirmation: confirmation)
    }

    private final class MemoryOfflineStore: OfflineStateStore, @unchecked Sendable {
        private let lock = NSLock()
        private var blobs: [String: Data] = [:]
        func read(_ alias: String) throws -> Data? { lock.scoped { blobs[alias] } }
        func write(_ alias: String, _ data: Data) throws { lock.scoped { blobs[alias] = data } }
        func delete(_ alias: String) throws { lock.scoped { blobs[alias] = nil } }
    }

    private func enrolled(_ b: SentomaruFlutterBridge) async {
        _ = await call(b, "initialize", config())
        let reply = await call(b, "enroll", challenge())
        XCTAssertEqual(reply.kind, .success)
    }

    func testTransactionKeyBeforeInitializeAndBeforeEnrollment() async {
        let b = transactionBridge(SoftwareTransactionKeys())
        var reply = await call(b, "txIsEnrolled")
        XCTAssertEqual(reply, .failure("NotInitialized"))
        _ = await call(b, "initialize", config())
        reply = await call(b, "txIsEnrolled") // no installation yet: there is no alias to hang the key on
        XCTAssertEqual(reply, .failure("NotInitialized"))
    }

    func testTransactionKeyCreateSignDiscard() async throws {
        let txKeys = SoftwareTransactionKeys()
        let b = transactionBridge(txKeys)
        await enrolled(b)
        var reply = await call(b, "txIsEnrolled")
        XCTAssertEqual(reply, .success(false))
        reply = await call(b, "txKeyCreate", ["biometricOnly": true])
        XCTAssertEqual((reply.value as? Data)?.count, 91)
        reply = await call(b, "txIsEnrolled") // staged only: the server has not accepted it yet
        XCTAssertEqual(reply, .success(false))
        reply = await call(b, "txKeyCommit")
        XCTAssertEqual(reply, .success(nil))
        reply = await call(b, "txIsEnrolled")
        XCTAssertEqual(reply, .success(true))
        reply = await call(b, "txSign", ["operationId": "0123456789abcdef-op", "body": Data("{\"amount\":10}".utf8), "reason": "Confirmar"])
        let value = try XCTUnwrap(reply.value as? String)
        XCTAssertTrue(TransactionSignature.isHeaderValue(value), value)
        reply = await call(b, "txSign", ["operationId": "x"]) // no body
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        reply = await call(b, "txKeyCreate", ["biometricOnly": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        reply = await call(b, "txDiscard")
        XCTAssertEqual(reply, .success(nil))
        reply = await call(b, "txIsEnrolled")
        XCTAssertEqual(reply, .success(false))
    }

    /// Shield #5: re-enrolling stages a new key; the old one keeps signing until `txKeyCommit` (after the server's 201).
    func testTransactionReEnrollmentKeepsTheOldKeyUntilCommit() async throws {
        let txKeys = SoftwareTransactionKeys()
        let b = transactionBridge(txKeys)
        await enrolled(b)
        var reply = await call(b, "txKeyCreate")
        let first = try XCTUnwrap(reply.value as? Data)
        _ = await call(b, "txKeyCommit")
        reply = await call(b, "txKeyCreate")
        let staged = try XCTUnwrap(reply.value as? Data)
        XCTAssertNotEqual(first, staged)
        reply = await call(b, "txIsEnrolled")
        XCTAssertEqual(reply, .success(true)) // the old key still stands
        reply = await call(b, "txKeyAbort") // the server refused
        XCTAssertEqual(reply, .success(nil))
        reply = await call(b, "txIsEnrolled")
        XCTAssertEqual(reply, .success(true))
        reply = await call(b, "txKeyCommit") // nothing staged any more
        XCTAssertEqual(reply, .failure("Transaction:NOT_ENROLLED"))
        reply = await call(b, "txSign", ["operationId": "0123456789abcdef-op", "body": Data()])
        XCTAssertEqual(reply.kind, .success)
    }

    func testTransactionErrorsAreTheClosedCodes() async {
        let txKeys = SoftwareTransactionKeys()
        let b = transactionBridge(txKeys)
        await enrolled(b)
        _ = await call(b, "txKeyCreate")
        _ = await call(b, "txKeyCommit")
        let cases: [(TransactionError, String)] = [
            (.cancelled, "Transaction:CANCELLED"), (.keyInvalidated, "Transaction:KEY_INVALIDATED"), (.lockedOut, "Transaction:LOCKED_OUT"),
            (.noUserAuthentication, "Transaction:NO_USER_AUTHENTICATION"), (.unavailable, "Transaction:UNAVAILABLE"),
            (.signingFailed, "Transaction:SIGNING_FAILED"), (.notEnrolled, "Transaction:NOT_ENROLLED"),
            (.invalidSummary, "Transaction:INVALID_SUMMARY"), (.screenCaptured, "Transaction:SCREEN_CAPTURED"),
        ]
        for (error, code) in cases {
            txKeys.failure = error
            let reply = await call(b, "txSign", ["operationId": "0123456789abcdef-op", "body": Data()])
            XCTAssertEqual(reply, .failure(code))
        }
    }

    func testTransactionConfirmAndSignProducesV3HeaderAndMapsOutcomes() async throws {
        let txKeys = SoftwareTransactionKeys()
        let recorded = LockBox<FakeConfirmation>()
        let outcomeBox = LockBox<ConfirmationOutcome>(.confirmed)
        let b = transactionBridge(txKeys) { texts in
            guard let outcome = outcomeBox.get() else { return nil }
            let fake = FakeConfirmation(outcome: outcome, texts: texts)
            recorded.set(fake)
            return fake
        }
        await enrolled(b)
        _ = await call(b, "txKeyCreate")
        _ = await call(b, "txKeyCommit")

        let summary: [String: Any] = [
            "amount": "1250.00",
            "currency": "BRL",
            "recipientName": "Favorecido Fictício",
            "recipientKey": "lab@exemplo.invalid",
            "recipientInstitution": "Banco Fictício",
        ]
        let texts: [String: Any] = [
            "title": "Confirm Pix",
            "confirm": "Send",
            "captured": "Stop recording",
        ]
        var reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op",
            "body": Data("{\"amount\":\"1250.00\"}".utf8),
            "summary": summary,
            "texts": texts,
            "reason": "Confirmar Pix",
        ])
        let v3 = try XCTUnwrap(reply.value as? String)
        XCTAssertTrue(v3.hasPrefix("sentomaru-tx-v3."), v3)
        XCTAssertTrue(TransactionSignature.isHeaderValue(v3), v3)
        XCTAssertEqual(recorded.get()?.seenTexts.title, "Confirm Pix")
        XCTAssertEqual(recorded.get()?.seenTexts.confirm, "Send")
        XCTAssertEqual(recorded.get()?.seenTexts.captured, "Stop recording")
        XCTAssertEqual(recorded.get()?.seenSummary?.amount, "1250.00")

        // Invalid summary format -> Transaction:INVALID_SUMMARY (never shows screen)
        var badSummary = summary
        badSummary["amount"] = "12.3"
        reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op",
            "body": Data(),
            "summary": badSummary,
        ])
        XCTAssertEqual(reply, .failure("Transaction:INVALID_SUMMARY"))

        // Cancelled -> Transaction:CANCELLED
        outcomeBox.set(.cancelled)
        reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op",
            "body": Data(),
            "summary": summary,
        ])
        XCTAssertEqual(reply, .failure("Transaction:CANCELLED"))

        // Screen captured -> Transaction:SCREEN_CAPTURED
        outcomeBox.set(.screenCaptured)
        reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op",
            "body": Data(),
            "summary": summary,
        ])
        XCTAssertEqual(reply, .failure("Transaction:SCREEN_CAPTURED"))

        // Nil presenter -> Transaction:UNAVAILABLE
        outcomeBox.set(nil)
        reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op",
            "body": Data(),
            "summary": summary,
        ])
        XCTAssertEqual(reply, .failure("Transaction:UNAVAILABLE"))

        // Bad params -> InvalidRequest:PARAMS
        outcomeBox.set(.confirmed)
        for badArgs: [String: Any] in [
            ["operationId": "0123456789abcdef-op", "body": Data()],
            ["operationId": "0123456789abcdef-op", "body": Data(), "summary": ["amount": "1.00"]],
            ["operationId": "0123456789abcdef-op", "body": Data(), "summary": summary, "texts": ["unknownKey": "x"]],
            ["operationId": "0123456789abcdef-op", "body": Data(), "summary": summary, "texts": ["title": "   "]],
            ["operationId": "0123456789abcdef-op", "body": Data(), "summary": summary, "reason": 123],
        ] {
            reply = await call(b, "txConfirmAndSign", badArgs)
            XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        }
    }

    /// #833: the two profiles without an amount cross the channel with `kind`; an unknown kind or key type is an invalid summary.
    func testTransactionConfirmAndSignSignsTheProfilesWithoutAnAmount() async throws {
        let txKeys = SoftwareTransactionKeys()
        let recorded = LockBox<FakeConfirmation>()
        let b = transactionBridge(txKeys) { texts in
            let fake = FakeConfirmation(outcome: .confirmed, texts: texts)
            recorded.set(fake)
            return fake
        }
        await enrolled(b)
        _ = await call(b, "txKeyCreate")
        _ = await call(b, "txKeyCommit")

        let pix: [String: Any] = ["kind": "pix_key_change", "keyType": "CPF", "newKey": "12345678909", "holderName": "Titular Fictício"]
        var reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op", "body": Data("{}".utf8), "summary": pix,
            "texts": ["pixKeyTitle": "Confirm the new PIX key", "keyTypeLabels": ["EVP": "Random key"]],
        ])
        let header = try XCTUnwrap(reply.value as? String)
        XCTAssertTrue(header.hasPrefix("sentomaru-tx-v3."), header)
        let shown = try XCTUnwrap(recorded.get()?.seenOperation)
        XCTAssertEqual(header.split(separator: ".")[3], Substring(TransactionSignature.base64URL(try XCTUnwrap(shown.hash()))))
        XCTAssertEqual(recorded.get()?.seenTexts.pixKeyTitle, "Confirm the new PIX key")
        XCTAssertEqual(recorded.get()?.seenTexts.keyTypeLabels[.evp], "Random key")
        XCTAssertEqual(recorded.get()?.seenTexts.keyTypeLabels[.cpf], "CPF")

        reply = await call(b, "txConfirmAndSign", [
            "operationId": "0123456789abcdef-op", "body": Data("{}".utf8),
            "summary": ["kind": "operation_approval", "action": "demand_completion", "subject": "Demanda 4821"],
            "texts": ["actionLabels": ["demand_completion": "Complete request"]],
        ])
        XCTAssertTrue((reply.value as? String)?.hasPrefix("sentomaru-tx-v3.") == true)
        XCTAssertEqual(recorded.get()?.seenTexts.actionLabels, ["demand_completion": "Complete request"])

        for bad: [String: Any] in [
            ["kind": "payment", "amount": "1.00"],
            ["kind": "pix_key_change", "keyType": "RANDOM", "newKey": "x", "holderName": "T"],
            ["kind": "pix_key_change", "keyType": "CPF", "newKey": "123.456.789-09", "holderName": "T"],
        ] {
            reply = await call(b, "txConfirmAndSign", ["operationId": "0123456789abcdef-op", "body": Data(), "summary": bad])
            XCTAssertEqual(reply, .failure("Transaction:INVALID_SUMMARY"))
        }
        for badArgs: [String: Any] in [
            ["summary": ["kind": "pix_key_change", "keyType": "CPF", "holderName": "T"]],
            ["summary": ["kind": 1]],
            ["summary": pix, "texts": ["actionLabels": "x"]],
            ["summary": pix, "texts": ["keyTypeLabels": ["EVP": " "]]],
        ] {
            reply = await call(b, "txConfirmAndSign", badArgs.merging(["operationId": "0123456789abcdef-op", "body": Data()]) { a, _ in a })
            XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
        }
    }

    private final class LockBox<T: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private var value: T?
        init(_ initial: T? = nil) { value = initial }
        func get() -> T? { lock.scoped { value } }
        func set(_ newValue: T?) { lock.scoped { value = newValue } }
    }

    func testSnapshotWithScreenAddsTheTwoScreenIds() async throws {
        let environment = SignalsEnvironment(runtime: .device, isTraced: { false }, fileExists: { _ in false },
                                             canWriteOutsideSandbox: { false }, loadedImages: { [] }, platform: "ios",
                                             osVersion: { "27.0.0" }, screens: { .init(captured: true, screenCount: 2) })
        let b = SentomaruFlutterBridge(signals: SignalsCollector(environment: environment, now: { Date(timeIntervalSince1970: 1_793_275_200) }))
        var reply = await call(b, "collectSignalsSnapshot", ["rasp": false])
        var ids = try XCTUnwrap((reply.value as? [String: Any])?["observations"] as? [[String: Any]]).compactMap { $0["capabilityId"] as? String }
        XCTAssertFalse(ids.contains("screen_shared"))
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "screen": true])
        let observations = try XCTUnwrap((reply.value as? [String: Any])?["observations"] as? [[String: Any]])
        ids = observations.compactMap { $0["capabilityId"] as? String }
        XCTAssertTrue(ids.contains("screen_capture") && ids.contains("screen_shared"), "\(ids)")
        // `screen` runs on the main thread (UIScreen): the facts above reach the observation.
        let shared = try XCTUnwrap(observations.first { $0["capabilityId"] as? String == "screen_shared" })
        XCTAssertEqual(shared["state"] as? String, "detected")
        reply = await call(b, "collectSignalsSnapshot", ["rasp": false, "screen": "yes"])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
    }

    // MARK: - Signal events (D-15c, iOS)

    private final class Sent: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [[String: Any]] = []
        func add(_ reply: [String: Any]) { lock.lock(); list.append(reply); lock.unlock() }
        var items: [[String: Any]] { lock.lock(); defer { lock.unlock() }; return list }
    }

    private final class Flag: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        var isOn: Bool { get { lock.lock(); defer { lock.unlock() }; return value } set { lock.lock(); value = newValue; lock.unlock() } }
    }

    /// The listener queue is the main queue: a block queued after the collection runs after its events.
    private func drain() async { await withCheckedContinuation { c in DispatchQueue.main.async { c.resume() } } }

    private func eventsBridge(traced: Flag = Flag(), jailbroken: Bool = false) -> SentomaruFlutterBridge {
        let environment = SignalsEnvironment(runtime: .device, isTraced: { traced.isOn }, fileExists: { _ in jailbroken },
                                             canWriteOutsideSandbox: { false }, loadedImages: { [] }, platform: "ios",
                                             osVersion: { "27.0.0" })
        return SentomaruFlutterBridge(signals: SignalsCollector(environment: environment, now: { Date(timeIntervalSince1970: 1_793_275_200) }))
    }

    func testNoEventIsBuiltWhileDartDoesNotListen() async {
        let b = eventsBridge()
        XCTAssertNil(b.eventHub.current())
        let reply = await call(b, "collectSignalsSnapshot", ["rasp": false])
        XCTAssertEqual(reply.kind, .success)
        XCTAssertNil(b.eventHub.current())
    }

    func testAListenerGetsTheThreeBaselineEventsOnceAndThenOnlyChanges() async throws {
        let traced = Flag()
        let b = eventsBridge(traced: traced, jailbroken: true)
        let sent = Sent()
        b.eventHub.listen { sent.add($0) }
        _ = await call(b, "collectSignalsSnapshot", ["rasp": false])
        _ = await call(b, "collectSignalsSnapshot", ["rasp": false]) // same state: nothing new
        await drain()
        XCTAssertEqual(Set(sent.items.compactMap { $0["capabilityId"] as? String }), ["root_indicated", "debug_attached", "emulator_detected"])
        XCTAssertEqual(sent.items.count, 3)
        let root = try XCTUnwrap(sent.items.first { $0["capabilityId"] as? String == "root_indicated" })
        XCTAssertEqual(root["kind"] as? String, "signal")
        XCTAssertEqual(root["type"] as? String, "root_indicated")
        XCTAssertEqual(root["state"] as? String, "DETECTED")
        XCTAssertEqual(root["reasonCodes"] as? [String], ["jb_path"])
        XCTAssertNotNil(root["sequence"] as? Int)
        XCTAssertNotNil(root["catalogVersion"] as? String)
        traced.isOn = true
        _ = await call(b, "collectSignals")
        await drain()
        XCTAssertEqual(sent.items.count, 4)
        XCTAssertEqual(sent.items.last?["capabilityId"] as? String, "debug_attached")
        XCTAssertEqual(sent.items.last?["reasonCodes"] as? [String], ["debugger_connected"])
        // Nothing but the closed vocabulary leaves: no path, no detail member.
        XCTAssertFalse("\(sent.items)".contains("/"))
    }

    func testCancelStopsTheEventsAndANewListenerSeesTheFirstObservationAgain() async {
        let b = eventsBridge()
        let first = Sent()
        b.eventHub.listen { first.add($0) }
        _ = await call(b, "collectSignalsSnapshot", ["rasp": false])
        await drain()
        XCTAssertEqual(first.items.count, 3)
        b.eventHub.cancel()
        XCTAssertNil(b.eventHub.current())
        _ = await call(b, "collectSignalsSnapshot", ["rasp": false])
        await drain()
        XCTAssertEqual(first.items.count, 3)
        let second = Sent()
        b.eventHub.listen { second.add($0) }
        _ = await call(b, "collectSignalsSnapshot", ["rasp": false])
        await drain()
        XCTAssertEqual(second.items.count, 3)
        XCTAssertEqual(first.items.count, 3)
    }

    func testAnOlderSubscriptionNeverReceivesAfterANewOne() async {
        let b = eventsBridge()
        let old = Sent(), new = Sent()
        b.eventHub.listen { old.add($0) }
        b.eventHub.listen { new.add($0) }
        _ = await call(b, "collectSignalsSnapshot", ["rasp": false])
        await drain()
        XCTAssertTrue(old.items.isEmpty)
        XCTAssertEqual(new.items.count, 3)
    }

    func testDetachDropsTheSubscription() async {
        let b = eventsBridge()
        b.eventHub.listen { _ in }
        XCTAssertNotNil(b.eventHub.current())
        b.detach()
        XCTAssertNil(b.eventHub.current())
    }

    private var permitJson: String {
        let seed = TransactionSignature.base64URL(Data(1...32)) // synthetic
        return """
        {"permitId":"6f1c0000-0000-4000-8000-00000000d026","chainSeed":"\(seed)",
         "issuedAt":"2020-01-01T00:00:00Z","validUntil":"2099-01-01T00:00:00Z","maxItems":2,"driftToleranceSeconds":120}
        """
    }

    func testOfflineSealAndReconcileBody() async throws {
        let b = transactionBridge(SoftwareTransactionKeys())
        await enrolled(b)
        let digest = Data(SHA256.hash(data: Data("payload".utf8)))
        var seals: [[String: Any]] = []
        for _ in 0..<2 {
            let reply = await call(b, "offlineSeal", ["permit": permitJson, "operationDigest": digest])
            seals.append(try XCTUnwrap(reply.value as? [String: Any]))
        }
        XCTAssertEqual(seals.map { $0["seq"] as? Int }, [0, 1])
        XCTAssertEqual(seals[1]["prevHash"] as? String, seals[0]["hash"] as? String)
        var reply = await call(b, "offlineSeal", ["permit": permitJson, "operationDigest": digest])
        XCTAssertEqual(reply, .failure("Offline:CHAIN_FULL"))
        reply = await call(b, "offlineSeal", ["permit": permitJson, "operationDigest": Data(count: 5)])
        XCTAssertEqual(reply, .failure("Offline:INVALID_DIGEST"))
        reply = await call(b, "offlineSeal", ["permit": "{}", "operationDigest": digest])
        XCTAssertEqual(reply, .failure("Offline:PERMIT_INVALID"))

        reply = await call(b, "offlineReconcileBody", ["permit": permitJson, "seals": seals])
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: try XCTUnwrap(reply.value as? Data)) as? [String: Any])
        XCTAssertEqual(object["permitId"] as? String, "6f1c0000-0000-4000-8000-00000000d026")
        XCTAssertEqual((object["items"] as? [[String: Any]])?.count, 2)
        reply = await call(b, "offlineReconcileBody", ["permit": permitJson, "seals": [["seq": 0]]])
        XCTAssertEqual(reply, .failure("InvalidRequest:PARAMS"))
    }

    func testOfflineSealNeedsAnInstallation() async {
        let b = transactionBridge(SoftwareTransactionKeys())
        _ = await call(b, "initialize", config())
        let reply = await call(b, "offlineSeal", ["permit": permitJson, "operationDigest": Data(count: 32)])
        XCTAssertEqual(reply, .failure("NotEnrolled"))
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

    func testFactoryWithoutAReattestSendAnswersInvalidRequestParams() async {
        let b = await initializedWithRoutesButNoSend()
        let r8 = await call(b, "reattest")
        XCTAssertEqual(r8, .failure("InvalidRequest:PARAMS"))
    }

    private func initializedWithRoutesButNoSend() async -> SentomaruFlutterBridge {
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
}
