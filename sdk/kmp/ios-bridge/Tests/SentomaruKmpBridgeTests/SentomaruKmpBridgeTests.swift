import Foundation
import Sentomaru
import SentomaruHybridCore
@testable import SentomaruKmpBridge
import XCTest

// K3: the facade over SentomaruHybridBridge, with an SDK client on in-memory seams (no Secure Enclave, Keychain, App Attest,
// network): `swift test` on the Mac host. Device-only behaviour is not proven here. The dispatcher itself is covered by
// sdk/ios-hybrid-core; these tests cover the typing and the error mapping of the facade.

private struct NoKeys: InstallationKeys {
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

private struct NoAppAttest: AppAttestService {
    var isSupported: Bool { false }
    func generateKey() async throws -> String { throw SentomaruError.unsupported(.APP_ATTEST) }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { throw SentomaruError.unsupported(.APP_ATTEST) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { throw SentomaruError.unsupported(.APP_ATTEST) }
}

final class SentomaruKmpBridgeTests: XCTestCase {
    private func facade() -> SentomaruKmpBridge {
        let factory: SentomaruHybridBridge.Factory = { config in
            let client = SentomaruClient(config: config, keys: NoKeys(), store: MemoryStore(), appAttest: NoAppAttest())
            return .init(client: client, enroll: { _ in throw SentomaruError.unsupported(.APP_ATTEST) },
                         renew: { _ in throw SentomaruError.invalidRequest(.PARAMS) })
        }
        return SentomaruKmpBridge(bridge: SentomaruHybridBridge(factory: factory))
    }

    private func initialized() async -> SentomaruKmpBridge {
        let f = facade()
        let error = await withCheckedContinuation { c in
            f.initialize(organization: "org", app: "app", environment: "hml", allowedHosts: ["consumer.example"],
                         enrollmentUrl: "https://consumer.example/enroll", rotationGracePeriodDays: 7, renewalUrl: nil,
                         declaredEnforce: false, declaredInstallationResponse: false) { c.resume(returning: $0) }
        }
        XCTAssertNil(error)
        return f
    }

    private func code(_ error: NSError?) -> String? { error?.localizedDescription }

    func testStateBeforeInitializeIsNotInitialized() async {
        let f = facade() // kept alive: the bridge answers through a weak reference
        let (value, error) = await withCheckedContinuation { c in f.state { c.resume(returning: ($0, $1)) } }
        XCTAssertNil(value)
        XCTAssertEqual(code(error), "NotInitialized")
        XCTAssertEqual(error?.domain, sentomaruKmpErrorDomain)
    }

    func testInvalidConfigurationIsConfigurationError() async {
        let f = facade()
        let error = await withCheckedContinuation { c in
            f.initialize(organization: "Bad Scope", app: "app", environment: "hml", allowedHosts: ["consumer.example"],
                                enrollmentUrl: "https://consumer.example/enroll", rotationGracePeriodDays: 7, renewalUrl: nil,
                                declaredEnforce: false, declaredInstallationResponse: false) { c.resume(returning: $0) }
        }
        XCTAssertEqual(code(error), "ConfigurationError")
    }

    func testFreshInstallationIsNotEnrolledWithoutSession() async {
        let f = await initialized()
        let (state, e1) = await withCheckedContinuation { c in f.state { c.resume(returning: ($0, $1)) } }
        XCTAssertEqual(state, "NotEnrolled"); XCTAssertNil(e1)
        let (session, e2) = await withCheckedContinuation { c in f.sessionId { c.resume(returning: ($0, $1)) } }
        XCTAssertNil(session); XCTAssertNil(e2)
    }

    func testSignBeforeEnrollmentSurfacesTheNativeCode() async {
        let f = await initialized()
        let (headers, error) = await withCheckedContinuation { c in
            f.sign(method: "POST", targetUri: "https://consumer.example/x", operation: "op", body: nil, optionalHeaders: [:]) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(headers)
        XCTAssertEqual(code(error), "NotEnrolled")
    }

    func testRequiresHardwareIsRefusedOnIosBeforeAnythingIsCreated() async {
        let f = await initialized()
        let (grant, error) = await withCheckedContinuation { c in
            f.enroll(challengeId: "11111111-1111-4111-8111-111111111111",
                     token: Data(repeating: 1, count: 32).base64EncodedString(), attestationChallenge: Data(repeating: 2, count: 32),
                     expiresAtEpochMs: 4_000_000_000_000, requiresHardware: true) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(grant)
        XCTAssertEqual(code(error), "InvalidRequest:PARAMS")
    }

    func testRenewWithoutRouteIsInvalidRequestParams() async {
        let f = await initialized()
        let (value, error) = await withCheckedContinuation { c in f.renewSession(expectedSessionId: nil) { c.resume(returning: ($0, $1)) } }
        XCTAssertNil(value)
        XCTAssertEqual(code(error), "InvalidRequest:PARAMS")
    }

    func testResetOnAFreshInstallationIsHarmless() async {
        let f = await initialized()
        let error = await withCheckedContinuation { c in f.reset { c.resume(returning: $0) } }
        XCTAssertNil(error)
    }

    func testSnapshotCarriesTimingAndObservationsAndMarksAndroidOnlyIdsUnsupported() async {
        let f = await initialized()
        let (snap, error) = await withCheckedContinuation { c in
            f.collectSignalsSnapshot(rasp: true, expectedSignerDigests: [String(repeating: "0", count: 64)]) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(error)
        XCTAssertNotNil(snap)
        XCTAssertFalse(snap?.collectedAt.isEmpty ?? true)
        XCTAssertGreaterThanOrEqual(snap?.durationMs ?? -1, 0)
        let byId = Dictionary(uniqueKeysWithValues: (snap?.observations ?? []).map { ($0.capabilityId, $0) })
        XCTAssertEqual(byId["app_signer_mismatch"]?.state, "unsupported")  // no signing-certificate check exists on iOS
    }

    func testSnapshotWithoutArgumentsCollectsOnlyTheDefaults() async {
        let f = await initialized()
        let (snap, error) = await withCheckedContinuation { c in f.collectSignalsSnapshot(rasp: false, expectedSignerDigests: nil) { c.resume(returning: ($0, $1)) } }
        XCTAssertNil(error)
        XCTAssertNotNil(snap)
        XCTAssertNil(byIdState(snap, "app_signer_mismatch"))  // not requested, so not collected
    }

    // Plano 44: `session` and `screen` reach the iOS core; screen_capture has no iOS check, so it comes back unsupported.
    func testSnapshotWithSessionAndScreenAddsTheirIds() async {
        let f = await initialized()
        let (snap, error) = await withCheckedContinuation { c in
            f.collectSignalsSnapshot(rasp: false, expectedSignerDigests: nil, session: true, screen: true) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(error)
        XCTAssertEqual(byIdState(snap, "screen_capture"), "unsupported")
        XCTAssertNotNil(byIdState(snap, "screen_shared"))
        XCTAssertNotNil(byIdState(snap, "call_active"))
    }

    private func byIdState(_ snap: SentomaruKmpSnapshot?, _ id: String) -> String? { snap?.observations.first { $0.capabilityId == id }?.state }

    // K6 finding 6: a reply that breaks the contract is not turned into data with empty fields.
    func testStrictReadersRefuseAMissingOrMistypedField() {
        let item: [String: Any] = ["capabilityId": "a", "version": "1", "state": "detected", "source": "client_observed",
                                   "observedAt": "2026-11-26T10:00:00.000Z", "data": ["k": "v"]]
        XCTAssertNotNil(SentomaruKmpBridge.signal(item))
        for key in item.keys {
            var broken = item
            broken.removeValue(forKey: key)
            XCTAssertNil(SentomaruKmpBridge.signal(broken), "missing \(key)")
        }
        var mistyped = item
        mistyped["data"] = ["k": 1]
        XCTAssertNil(SentomaruKmpBridge.signal(mistyped))
        XCTAssertNil(SentomaruKmpBridge.signals([item, ["capabilityId": "b"]]), "one bad item refuses the list")

        let snapshot: [String: Any] = ["collectedAt": "2026-11-26T10:00:00.000Z", "durationMs": NSNumber(value: 5), "observations": [item]]
        XCTAssertEqual(SentomaruKmpBridge.snapshot(snapshot)?.durationMs, 5)
        XCTAssertNil(SentomaruKmpBridge.snapshot(["collectedAt": "x", "observations": [item]]), "durationMs missing")
        XCTAssertNil(SentomaruKmpBridge.snapshot(["durationMs": NSNumber(value: 1), "observations": [item]]), "collectedAt missing")
        XCTAssertNil(SentomaruKmpBridge.snapshot("not a map"))

        let grant = ["installationId": "i", "keyId": "k", "sessionId": "s", "hardwareStatus": "hardware", "attestationStatus": "verified"]
        XCTAssertNotNil(SentomaruKmpBridge.grant(grant))
        XCTAssertNil(SentomaruKmpBridge.grant(grant.filter { $0.key != "keyId" }))
    }
}
