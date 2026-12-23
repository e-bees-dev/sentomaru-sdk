import Foundation
@testable import SentomaruHybridCore
import XCTest

// D-22d: the text layer of SentomaruTextBridge (Unity iOS), on the Mac host. Only the conversions and the dispatcher's own
// refusals are exercised here (no client is built: Secure Enclave and App Attest are device-only, as for HybridBridgeTests).
final class TextBridgeTests: XCTestCase {
    private func object(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath)
        while dir.path != "/" {
            dir.deleteLastPathComponent()
            let candidate = dir.appendingPathComponent("contracts/sdk/hybrid-bridge-v1-vectors.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: candidate)) as? [String: Any])
            }
        }
        throw XCTSkip("contracts/sdk/hybrid-bridge-v1-vectors.json not found above \(#filePath)")
    }

    func testStateBeforeInitializeIsNotInitialized() throws {
        let reply = try object(SentomaruTextBridge().callBlocking("state", argsJSON: "{}", timeoutMs: 5_000))
        XCTAssertEqual(reply["code"] as? String, "NotInitialized")
        XCTAssertNil(reply["value"])
    }

    func testArgsThatAreNotAJsonObjectAreInvalidRequestParams() throws {
        for bad in ["", "[]", "\"x\"", "{", "null"] {
            let reply = try object(SentomaruTextBridge().callBlocking("state", argsJSON: bad, timeoutMs: 5_000))
            XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS", bad)
        }
    }

    func testBodyCrossesAsCanonicalBase64VectorsAndNonCanonicalIsRefused() throws {
        let v = try vectors()
        let good = try XCTUnwrap(v["bytes"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(good.count, 5)
        for item in good {
            let hex = try XCTUnwrap(item["hex"] as? String), text = try XCTUnwrap(item["base64"] as? String)
            var bytes = Data()
            var index = hex.startIndex
            while index < hex.endIndex {
                let next = hex.index(index, offsetBy: 2)
                bytes.append(UInt8(hex[index..<next], radix: 16)!)
                index = next
            }
            XCTAssertEqual(SentomaruTextBridge.canonicalBase64(text), bytes, hex)
        }
        let bad = try XCTUnwrap(v["bytesRejected"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(bad.count, 10)
        for item in bad {
            let text = try XCTUnwrap(item["base64"] as? String)
            XCTAssertNil(SentomaruTextBridge.canonicalBase64(text), text)
            let args = try String(data: JSONSerialization.data(withJSONObject: ["body": text]), encoding: .utf8)!
            let reply = try object(SentomaruTextBridge().callBlocking("sign", argsJSON: args, timeoutMs: 5_000))
            XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS", text)
        }
    }

    func testNotImplementedMethodsAreUnimplemented() throws {
        let bridge = SentomaruTextBridge()
        // Before initialize the dispatcher answers NotInitialized for client methods; the Flutter-only one never reaches a client.
        for method in ["scaffoldInfo", "nope"] {
            let reply = try object(bridge.callBlocking(method, argsJSON: "{}", timeoutMs: 5_000))
            XCTAssertEqual(reply["code"] as? String, "Unimplemented", method)
        }
    }

    // w220-18: reattestation is implemented, so before `initialize` it answers NotInitialized, not Unimplemented.
    func testReattestationBeforeInitializeIsNotInitialized() throws {
        let bridge = SentomaruTextBridge()
        for method in ["reattestationDue", "reattestIfDue", "reattest"] {
            let reply = try object(bridge.callBlocking(method, argsJSON: "{}", timeoutMs: 5_000))
            XCTAssertEqual(reply["code"] as? String, "NotInitialized", method)
        }
    }

    func testReplyShapes() throws {
        XCTAssertEqual(SentomaruTextBridge.replyText(.success(nil)), "{\"value\":null}")
        XCTAssertEqual(SentomaruTextBridge.replyText(.success(["a": "b"])), "{\"value\":{\"a\":\"b\"}}")
        XCTAssertEqual(SentomaruTextBridge.replyText(.success(true)), "{\"value\":true}")
        let failure = try object(SentomaruTextBridge.replyText(.failure("ServerRejected:SUSPENDED")))
        XCTAssertEqual(failure["code"] as? String, "ServerRejected:SUSPENDED")
        XCTAssertNotNil(failure["message"] as? String)
        XCTAssertEqual(try object(SentomaruTextBridge.replyText(.notImplemented))["code"] as? String, "Unimplemented")
        // A value JSON cannot hold is a ChannelError, never a crash.
        XCTAssertEqual(try object(SentomaruTextBridge.replyText(.success(Double.nan)))["code"] as? String, "ChannelError")
    }

    func testTimeoutIsChannelErrorAndALateAnswerIsDropped() throws {
        let slow = SentomaruHybridBridge { _ in
            Thread.sleep(forTimeInterval: 0.6)
            throw NSError(domain: "slow", code: 1)
        }
        let args = """
        {"organization":"acme","app":"shop","environment":"hml","enrollmentUrl":"https://api.example.test/e","allowedHosts":["api.example.test"]}
        """
        let started = Date()
        let reply = try object(SentomaruTextBridge(core: slow).callBlocking("initialize", argsJSON: args, timeoutMs: 100))
        XCTAssertEqual(reply["code"] as? String, "ChannelError")
        XCTAssertEqual(reply["message"] as? String, "timeout")
        XCTAssertLessThan(Date().timeIntervalSince(started), 0.5)
    }

    func testTheCExportsRoundTripAndNullIsAChannelError() throws {
        let pointer = try XCTUnwrap(sentomaru_call("state", "{}", 5_000))
        XCTAssertEqual(try object(String(cString: pointer))["code"] as? String, "NotInitialized")
        sentomaru_free(pointer)
        let nullReply = try XCTUnwrap(sentomaru_call(nil, nil, 0))
        XCTAssertEqual(try object(String(cString: nullReply))["code"] as? String, "ChannelError")
        sentomaru_free(nullReply)
    }
}
