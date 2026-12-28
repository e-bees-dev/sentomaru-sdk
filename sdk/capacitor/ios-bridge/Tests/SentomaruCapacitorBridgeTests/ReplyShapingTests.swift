import Foundation
@testable import SentomaruCapacitorBridge
import SentomaruHybridCore
import XCTest

final class ReplyShapingTests: XCTestCase {
    func testADictionaryPassesThroughUnchanged() {
        let data = SentomaruCapacitorReply.data(["sessionId": "s1", "keyId": "k1"])
        XCTAssertEqual(data as? [String: String], ["sessionId": "s1", "keyId": "k1"])
    }

    func testAScalarIsWrappedUnderValue() {
        XCTAssertEqual(SentomaruCapacitorReply.data("Enrolled") as? [String: String], ["value": "Enrolled"])
        XCTAssertEqual(SentomaruCapacitorReply.data(true) as? [String: Bool], ["value": true])
    }

    func testAnArrayIsWrappedUnderValue() {
        let data = SentomaruCapacitorReply.data([1, 2, 3])
        XCTAssertEqual(data["value"] as? [Int], [1, 2, 3])
    }

    func testNilIsWrappedAsNSNull() {
        let data = SentomaruCapacitorReply.data(nil)
        XCTAssertTrue(data["value"] is NSNull)
    }

    // w220-18: the reattestation replies. A map passes through (its absent members stay NSNull, which the plugin's JSON object
    // takes), and `reattestationDue`'s bool is wrapped under `value`.
    func testTheReattestationRepliesShapeAsTheCapacitorPluginResolvesThem() {
        let wait = SentomaruCapacitorReply.data(SentomaruHybridBridge.reattestationReply(.notNow(.RATE_LIMITED, retryAfterSeconds: 90)))
        XCTAssertEqual(wait["outcome"] as? String, "notNow")
        XCTAssertEqual(wait["reason"] as? String, "RATE_LIMITED")
        XCTAssertEqual(wait["retryAfterMs"] as? Int, 90_000)
        XCTAssertNil(wait["value"], "a map is not wrapped")
        let refused = SentomaruCapacitorReply.data(SentomaruHybridBridge.reattestationReply(.refused(code: "reattestation-disabled", status: 403)))
        XCTAssertEqual(refused["code"] as? String, "reattestation-disabled")
        XCTAssertEqual(refused["status"] as? Int, 403)
        let completed: [String: Any] = ["outcome": "completed", "result": ["buildMatchReason": NSNull(), "replayed": false] as [String: Any]]
        XCTAssertTrue(JSONSerialization.isValidJSONObject(SentomaruCapacitorReply.data(completed)))
        XCTAssertEqual(SentomaruCapacitorReply.data(true) as? [String: Bool], ["value": true])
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
            let map = SentomaruCapacitorReply.data(reply.value)
            XCTAssertTrue(JSONSerialization.isValidJSONObject(map), name)
            let states = try XCTUnwrap(map["observations"] as? [[String: Any]], name)
                .filter { ids.contains($0["capabilityId"] as? String ?? "") }.map { $0["state"] as? String }
            XCTAssertEqual(states, expect == "absent" ? [] : Array(repeating: "unsupported", count: ids.count), name)
        }
    }
}
