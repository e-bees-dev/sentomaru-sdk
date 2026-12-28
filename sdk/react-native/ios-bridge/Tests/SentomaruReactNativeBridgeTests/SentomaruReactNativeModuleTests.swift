import Foundation
@testable import SentomaruReactNativeBridge
import SentomaruHybridCore
import XCTest

/// `SentomaruReactNativeModule` is real, compiled Swift (no React import, see its own doc comment): these tests
/// exercise it exactly as the `.m` extern declarations would call it, with resolver/rejecter blocks matching
/// `RCTPromiseResolveBlock`/`RCTPromiseRejectBlock`'s own shape.
final class SentomaruReactNativeModuleTests: XCTestCase {
    private enum Settled: Equatable {
        case resolved(String)
        case rejected(String, String?)
    }

    private func call(_ body: (SentomaruReactNativeModule, @escaping SentomaruReactNativeModule.Resolve,
                                @escaping SentomaruReactNativeModule.Reject) -> Void) async -> Settled {
        let module = SentomaruReactNativeModule()
        return await withCheckedContinuation { continuation in
            body(module,
                 { value in continuation.resume(returning: .resolved(String(describing: value))) },
                 { code, message, _ in continuation.resume(returning: .rejected(code ?? "", message)) })
        }
    }

    func testRequiresMainQueueSetupIsFalse() {
        XCTAssertFalse(SentomaruReactNativeModule.requiresMainQueueSetup())
    }

    func testStateBeforeInitializeRejectsNotInitialized() async {
        let result = await call { module, resolve, reject in module.state(resolver: resolve, rejecter: reject) }
        XCTAssertEqual(result, .rejected("NotInitialized", "Sentomaru native client not initialized"))
    }

    func testSessionIdBeforeInitializeResolvesNil() async {
        let result = await call { module, resolve, reject in module.sessionId(resolver: resolve, rejecter: reject) }
        XCTAssertEqual(result, .resolved(String(describing: Optional<Any>.none)))
    }

    // #840: the per-method selector reaches the sealed reader; "x" is outside `assets/`, refused as Android refuses it.
    func testSealedLoadReachesTheCore() async {
        let result = await call { module, resolve, reject in module.sealedLoad(["key": "x"], resolver: resolve, rejecter: reject) }
        XCTAssertEqual(result, .rejected("ChannelError", "Native sealed read failed"))
    }

    func testInitializeRefusesAMissingOrganization() async {
        let result = await call { module, resolve, reject in module.initialize([:], resolver: resolve, rejecter: reject) }
        XCTAssertEqual(result, .rejected("ConfigurationError", "Invalid or missing Sentomaru configuration"))
    }

    // w220-18: the three reattestation selectors reach the core (they were Unimplemented before).
    func testReattestationBeforeInitializeRejectsNotInitialized() async {
        let due = await call { module, resolve, reject in module.reattestationDue(resolver: resolve, rejecter: reject) }
        XCTAssertEqual(due, .rejected("NotInitialized", "Sentomaru native client not initialized"))
        let ifDue = await call { module, resolve, reject in module.reattestIfDue(["strongBox": false], resolver: resolve, rejecter: reject) }
        XCTAssertEqual(ifDue, .rejected("NotInitialized", "Sentomaru native client not initialized"))
        let now = await call { module, resolve, reject in module.reattest(nil, resolver: resolve, rejecter: reject) }
        XCTAssertEqual(now, .rejected("NotInitialized", "Sentomaru native client not initialized"))
    }

    func testInitializeChecksTheReattestationRoutesBeforeBuildingAClient() async {
        let base: [String: Any] = ["organization": "acme", "app": "shop", "environment": "hml",
                                   "enrollmentUrl": "https://api.example.test/v1/acme/shop/hml/installations",
                                   "allowedHosts": ["api.example.test"]]
        for extra: [String: Any] in [["reattestationChallengeUrl": "https://api.example.test/c"],
                                     ["reattestationChallengeUrl": "http://api.example.test/c", "reattestationSubmitUrl": "https://api.example.test/s"],
                                     ["reattestationChallengeUrl": "https://elsewhere.test/c", "reattestationSubmitUrl": "https://api.example.test/s"]] {
            let result = await call { module, resolve, reject in
                module.initialize(base.merging(extra) { $1 } as NSDictionary, resolver: resolve, rejecter: reject)
            }
            XCTAssertEqual(result, .rejected("ConfigurationError", "Invalid or missing Sentomaru configuration"), "\(extra)")
        }
    }

    // w221-4: the facade's single entry. Before it, `NativeModules.Sentomaru.call` did not exist on iOS.
    private enum Answer: Equatable {
        case resolved(String)
        case rejected(String, String?)
    }

    private func viaCall(_ module: SentomaruReactNativeModule, _ method: String, _ args: [String: Any]? = nil) async -> Answer {
        await withCheckedContinuation { continuation in
            module.call(method, args: args as NSDictionary?,
                        resolver: { value in continuation.resume(returning: .resolved(String(describing: value))) },
                        rejecter: { code, message, _ in continuation.resume(returning: .rejected(code ?? "", message)) })
        }
    }

    func testCallReachesTheCoreWithTheSharedCodes() async {
        let module = SentomaruReactNativeModule()
        var answer = await viaCall(module, "state")
        XCTAssertEqual(answer, .rejected("NotInitialized", "Sentomaru native client not initialized"))
        answer = await viaCall(module, "initialize", [:])
        XCTAssertEqual(answer, .rejected("ConfigurationError", "Invalid or missing Sentomaru configuration"))
        answer = await viaCall(module, "sessionId")
        XCTAssertEqual(answer, .resolved(String(describing: Optional<Any>.none)))
        // The Kotlin module's code for a method the core does not implement.
        answer = await viaCall(module, "scaffoldInfo")
        XCTAssertEqual(answer, .rejected("NotImplemented", "scaffoldInfo"))
        // #840: the sealed reader answers on iOS too; a path outside `assets/` is refused before the SDK reader.
        answer = await viaCall(module, "sealedLoad", ["key": "x"])
        XCTAssertEqual(answer, .rejected("ChannelError", "Native sealed read failed"))
        // The androidExtensions reach the core on iOS too (NotImplemented before w221-4).
        for method in ["txIsEnrolled", "txConfirmAndSign", "offlineSeal", "offlineReconcileBody"] {
            answer = await viaCall(module, method)
            XCTAssertEqual(answer, .rejected("NotInitialized", "Sentomaru native client not initialized"), method)
        }
        // `bytes` arguments are canonical Base64 or the call is refused before the core.
        answer = await viaCall(module, "sign", ["method": "POST", "targetUri": "https://a.test/x", "operation": "pay", "body": "AP8Q\n"])
        XCTAssertEqual(answer, .rejected("InvalidRequest:PARAMS", "argsJson is not a JSON object of the contract's arguments"))
    }

    // w226-25: the shared vector `deviceThreatIos` through the module's `call` selector, which the JS facade uses.
    func testDeviceThreatFollowsTheSharedVectors() async throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<6 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let vector = try XCTUnwrap(json["deviceThreatIos"] as? [String: Any])
        let ids = try XCTUnwrap(vector["observations"] as? [[String: Any]]).compactMap { $0["capabilityId"] as? String }
        XCTAssertEqual(ids.count, 6) // #914 (catalog 1.27.0): sms_app_untrusted
        let module = SentomaruReactNativeModule()
        for request in try XCTUnwrap(vector["requests"] as? [[String: Any]]) {
            let name = request["name"] as? String ?? "?", expect = try XCTUnwrap(request["expect"] as? String, name)
            let args = try XCTUnwrap(request["args"] as? [String: Any], name)
            // "|"-joined states of the six ids, or the refusal code.
            let answer: String = await withCheckedContinuation { continuation in
                module.call("collectSignalsSnapshot", args: args as NSDictionary, resolver: { value in
                    let observations = (value as? [String: Any])?["observations"] as? [[String: Any]]
                    continuation.resume(returning: observations.map { list in
                        list.filter { ids.contains($0["capabilityId"] as? String ?? "") }
                            .map { $0["state"] as? String ?? "?" }.joined(separator: "|")
                    } ?? "no observations")
                }, rejecter: { code, _, _ in continuation.resume(returning: code ?? "") })
            }
            switch expect {
            case "unsupported": XCTAssertEqual(answer, Array(repeating: expect, count: ids.count).joined(separator: "|"), name)
            case "absent": XCTAssertEqual(answer, "", name)
            default: XCTAssertEqual(answer, expect, name)
            }
        }
    }
}
