import Foundation
@testable import SentomaruCordovaBridge
import SentomaruHybridCore
import XCTest

final class ReplyShapingTests: XCTestCase {
    func testStatusMapsSuccessToOkAndEverythingElseToError() {
        XCTAssertEqual(SentomaruCordovaReply.status(for: .success), .ok)
        XCTAssertEqual(SentomaruCordovaReply.status(for: .failure), .error)
        XCTAssertEqual(SentomaruCordovaReply.status(for: .notImplemented), .error)
    }

    func testOptionsReadsTheFirstArgumentAsADictionary() {
        XCTAssertEqual(SentomaruCordovaReply.options(from: [["organization": "acme"]]) as? [String: String], ["organization": "acme"])
    }

    func testOptionsIsNilWithoutAnObjectFirstArgument() {
        XCTAssertNil(SentomaruCordovaReply.options(from: []))
        XCTAssertNil(SentomaruCordovaReply.options(from: ["not a dict"]))
    }

    // w220-18: a reattestation reply is a JSON object (`CDVPluginResult` serializes it), absent members as NSNull, and a
    // refusal of the core (no routes) is an error status.
    func testTheReattestationRepliesAreJSONAndTheirFailuresAreErrors() {
        let wait = SentomaruHybridBridge.reattestationReply(.notNow(.UNAVAILABLE, retryAfterSeconds: nil))
        XCTAssertTrue(JSONSerialization.isValidJSONObject(wait))
        XCTAssertEqual(wait["retryAfterMs"] as? Int, 0)
        XCTAssertTrue(JSONSerialization.isValidJSONObject(SentomaruHybridBridge.reattestationReply(.refused(code: "session-expired", status: 401))))
        let completed: [String: Any] = ["outcome": "completed", "result": ["attestationReason": NSNull(), "replayed": true] as [String: Any]]
        XCTAssertTrue(JSONSerialization.isValidJSONObject(completed))
        XCTAssertEqual(SentomaruCordovaReply.status(for: BridgeReply.failure(SentomaruHybridBridge.notConfigured).kind), .error)
        XCTAssertEqual(SentomaruCordovaReply.status(for: BridgeReply.success(wait).kind), .ok)
    }

    // w226-25: the shared vector `deviceThreatIos` (contracts/sdk/hybrid-bridge-v1-vectors.json).
    private func deviceThreatVector() throws -> (ids: [String], requests: [[String: Any]]) {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<6 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let vector = try XCTUnwrap(json["deviceThreatIos"] as? [String: Any])
        let observations = try XCTUnwrap(vector["observations"] as? [[String: Any]])
        return (observations.compactMap { $0["capabilityId"] as? String },
                try XCTUnwrap(vector["requests"] as? [[String: Any]]))
    }

    func testDeviceThreatFollowsTheSharedVectors() async throws {
        let (ids, requests) = try deviceThreatVector()
        XCTAssertEqual(ids.count, 6) // #914 (catalog 1.27.0): sms_app_untrusted
        let bridge = SentomaruHybridBridge()
        for request in requests {
            let name = request["name"] as? String ?? "?", expect = try XCTUnwrap(request["expect"] as? String, name)
            let args = try XCTUnwrap(request["args"] as? [String: Any], name)
            let reply = await withCheckedContinuation { continuation in
                bridge.handle("collectSignalsSnapshot", args) { continuation.resume(returning: $0) }
            }
            if expect == "ConfigurationError" {
                XCTAssertEqual(reply.code, expect, name)
                continue
            }
            XCTAssertEqual(SentomaruCordovaReply.status(for: reply.kind), .ok, name)
            let map = try XCTUnwrap(reply.value as? [String: Any], name)
            XCTAssertTrue(JSONSerialization.isValidJSONObject(map), name)
            let states = try XCTUnwrap(map["observations"] as? [[String: Any]], name)
                .filter { ids.contains($0["capabilityId"] as? String ?? "") }.map { $0["state"] as? String }
            XCTAssertEqual(states, expect == "absent" ? [] : Array(repeating: "unsupported", count: ids.count), name)
        }
    }
}
