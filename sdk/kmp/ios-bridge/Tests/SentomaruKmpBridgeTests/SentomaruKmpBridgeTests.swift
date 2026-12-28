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
                         renew: { _ in throw SentomaruError.invalidRequest(.PARAMS) },
                         reattest: { _ in ReattestationAnswer(status: 503, body: Data()) })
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

    // Plano 44: `session` and `screen` reach the iOS core; screen_capture is measured on iOS since w220-19 and, with no marked screen, comes back unknown.
    func testSnapshotWithSessionAndScreenAddsTheirIds() async {
        let f = await initialized()
        let (snap, error) = await withCheckedContinuation { c in
            f.collectSignalsSnapshot(rasp: false, expectedSignerDigests: nil, session: true, screen: true) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(error)
        XCTAssertEqual(byIdState(snap, "screen_capture"), "unknown")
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

    // MARK: - Reattestation and the iOS signals (w220-18, w220-19)

    private func initialized(routes: Bool) async -> SentomaruKmpBridge {
        let f = facade()
        let error = await withCheckedContinuation { c in
            f.initialize(organization: "org", app: "app", environment: "hml", allowedHosts: ["consumer.example"],
                         enrollmentUrl: "https://consumer.example/enroll", rotationGracePeriodDays: 7, renewalUrl: nil,
                         declaredEnforce: false, declaredInstallationResponse: false,
                         reattestationChallengeUrl: routes ? "https://consumer.example/reattest/challenge" : nil,
                         reattestationSubmitUrl: routes ? "https://consumer.example/reattest/submit" : nil,
                         reattestationMinIntervalSeconds: routes ? NSNumber(value: 3600) : nil) { c.resume(returning: $0) }
        }
        XCTAssertNil(error)
        return f
    }

    func testReattestationBeforeInitializeIsNotInitialized() async {
        let f = facade()
        let (due, dueError) = await withCheckedContinuation { c in f.reattestationDue { c.resume(returning: ($0, $1)) } }
        XCTAssertFalse(due)
        XCTAssertEqual(code(dueError), "NotInitialized")
        let (value, error) = await withCheckedContinuation { c in f.reattest { c.resume(returning: ($0, $1)) } }
        XCTAssertNil(value)
        XCTAssertEqual(code(error), "NotInitialized")
    }

    func testReattestationWithoutRoutesIsInvalidRequestParams() async {
        let f = await initialized(routes: false)
        let (_, dueError) = await withCheckedContinuation { c in f.reattestationDue { c.resume(returning: ($0, $1)) } }
        XCTAssertEqual(code(dueError), "InvalidRequest:PARAMS")
        for method in [f.reattest, f.reattestIfDue] {
            let (value, error) = await withCheckedContinuation { c in method { c.resume(returning: ($0, $1)) } }
            XCTAssertNil(value)
            XCTAssertEqual(code(error), "InvalidRequest:PARAMS")
        }
    }

    func testReattestationDueIsTrueWithRoutes() async {
        let f = await initialized(routes: true)
        let (due, error) = await withCheckedContinuation { c in f.reattestationDue { c.resume(returning: ($0, $1)) } }
        XCTAssertTrue(due)
        XCTAssertNil(error)
        // Not enrolled: the SDK's own code comes through, nothing is sent.
        let (value, failure) = await withCheckedContinuation { c in f.reattest { c.resume(returning: ($0, $1)) } }
        XCTAssertNil(value)
        XCTAssertEqual(code(failure), "NotEnrolled")
    }

    func testReattestationRoutesAreCheckedAtInitialize() async {
        let f = facade()
        for (challenge, submit, interval) in [("https://consumer.example/c", nil, nil), ("http://consumer.example/c", "https://consumer.example/s", nil),
                                              ("https://elsewhere.test/c", "https://consumer.example/s", nil),
                                              ("https://consumer.example/c", "https://consumer.example/s", NSNumber(value: 0))] as [(String?, String?, NSNumber?)] {
            let error = await withCheckedContinuation { c in
                f.initialize(organization: "org", app: "app", environment: "hml", allowedHosts: ["consumer.example"],
                             enrollmentUrl: "https://consumer.example/enroll", rotationGracePeriodDays: 7, renewalUrl: nil,
                             declaredEnforce: false, declaredInstallationResponse: false, reattestationChallengeUrl: challenge,
                             reattestationSubmitUrl: submit, reattestationMinIntervalSeconds: interval) { c.resume(returning: $0) }
            }
            XCTAssertEqual(code(error), "ConfigurationError", "\(String(describing: challenge)) \(String(describing: submit))")
        }
    }

    func testReattestationReaderTypesTheThreeOutcomesAndRefusesTheRest() {
        let result: [String: Any] = ["installationId": "i", "challengeId": "c", "reattestedAt": "2026-12-21T12:00:00Z",
                                     "hardwareStatus": "device_attested", "attestationStatus": "verified",
                                     "attestationReason": "app_assertion", "buildMatchState": "unsupported", "buildMatchReason": NSNull(),
                                     "appIdentityState": "unknown", "appIdentityReason": "registry_empty", "replayed": false]
        let done = SentomaruKmpBridge.reattestation(["outcome": "completed", "result": result])
        XCTAssertEqual(done?.outcome, "completed")
        XCTAssertEqual(done?.hardwareStatus, "device_attested")
        XCTAssertEqual(done?.attestationReason, "app_assertion")
        XCTAssertNil(done?.buildMatchReason, "NSNull is an absent member")
        XCTAssertEqual(done?.appIdentityReason, "registry_empty")
        XCTAssertEqual(done?.replayed, false)
        for key in ["installationId", "challengeId", "reattestedAt", "hardwareStatus", "attestationStatus", "replayed"] {
            var broken = result
            broken.removeValue(forKey: key)
            XCTAssertNil(SentomaruKmpBridge.reattestation(["outcome": "completed", "result": broken]), "missing \(key)")
        }
        let wait = SentomaruKmpBridge.reattestation(["outcome": "notNow", "reason": "RATE_LIMITED", "retryAfterMs": NSNumber(value: 90_000)])
        XCTAssertEqual(wait?.reason, "RATE_LIMITED")
        XCTAssertEqual(wait?.retryAfterMs, 90_000)
        XCTAssertNil(SentomaruKmpBridge.reattestation(["outcome": "notNow", "reason": "RATE_LIMITED", "retryAfterMs": NSNumber(value: -1)]))
        let refused = SentomaruKmpBridge.reattestation(["outcome": "refused", "code": "reattestation-disabled", "status": NSNumber(value: 403)])
        XCTAssertEqual(refused?.code, "reattestation-disabled")
        XCTAssertEqual(refused?.status, 403)
        XCTAssertNil(SentomaruKmpBridge.reattestation(["outcome": "refused", "code": "", "status": NSNumber(value: 403)]))
        XCTAssertNil(SentomaruKmpBridge.reattestation(["outcome": "other"]))
        XCTAssertNil(SentomaruKmpBridge.reattestation("not a map"))
    }

    func testSnapshotAsksForTheNativeHookOnlyByName() async {
        let f = await initialized()
        let (plain, _) = await withCheckedContinuation { c in
            f.collectSignalsSnapshot(rasp: false, expectedSignerDigests: nil, session: false, screen: false) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(byIdState(plain, "native_hook_indicated"))
        let (asked, error) = await withCheckedContinuation { c in
            f.collectSignalsSnapshot(rasp: false, expectedSignerDigests: nil, session: false, screen: false, nativeHook: true) { c.resume(returning: ($0, $1)) }
        }
        XCTAssertNil(error)
        XCTAssertNotNil(byIdState(asked, "native_hook_indicated"))
    }

    // contracts/sdk/hybrid-bridge-v1-vectors.json `reattestationReplies`: the facade types every reply the core sends.
    func testTheSharedVectorsAreTypedByTheFacade() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = root.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vectors = try XCTUnwrap(json["reattestationReplies"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(vectors.count, 11)
        for vector in vectors {
            let name = vector["name"] as? String ?? "?"
            let reply = try XCTUnwrap(vector["reply"] as? [String: Any], name)
            let typed = try XCTUnwrap(SentomaruKmpBridge.reattestation(reply), name)
            XCTAssertEqual(typed.outcome, reply["outcome"] as? String, name)
            switch typed.outcome {
            case "completed":
                let result = try XCTUnwrap(reply["result"] as? [String: Any], name)
                XCTAssertEqual(typed.hardwareStatus, result["hardwareStatus"] as? String, name)
                XCTAssertEqual(typed.attestationReason, result["attestationReason"] as? String, name)
                XCTAssertNil(typed.buildMatchReason, name)
                XCTAssertEqual(typed.replayed, result["replayed"] as? Bool, name)
            case "notNow":
                XCTAssertEqual(typed.reason, reply["reason"] as? String, name)
                XCTAssertEqual(typed.retryAfterMs, (reply["retryAfterMs"] as? NSNumber)?.int64Value, name)
            case "refused":
                XCTAssertEqual(typed.code, reply["code"] as? String, name)
                XCTAssertEqual(typed.status, (reply["status"] as? NSNumber)?.intValue, name)
            default: XCTFail("\(name): unknown outcome")
            }
        }
    }

    // Plan 44 (F1-6): asked for, `app_virtualized` is `unsupported` on iOS; not asked, absent.
    func testVirtualizedIsUnsupportedNeverClean() async throws {
        let f = await initialized() // held for the test: a bridge released before the reply never calls back
        for asked in [true, false] {
            let states: [String] = try await withCheckedThrowingContinuation { done in
                f.collectSignalsSnapshot(rasp: false, expectedSignerDigests: nil, session: false, screen: false,
                                                            nativeHook: false, virtualized: asked) { snapshot, error in
                    if let snapshot { done.resume(returning: snapshot.observations.filter { $0.capabilityId == "app_virtualized" }.map(\.state)) }
                    else { done.resume(throwing: error ?? CancellationError()) }
                }
            }
            XCTAssertEqual(states, asked ? ["unsupported"] : [])
        }
    }

}
