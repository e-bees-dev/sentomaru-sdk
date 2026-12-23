import CryptoKit
import Foundation
@testable import Sentomaru
@testable import SentomaruCore
import XCTest

/// W-B06/Plano 46: the Cordova iOS offline permission chain, on the Mac host. It runs the COPY of the SDK
/// that the plugin ships (`ios/Sources`, vendored byte for byte by scripts/vendor-ios.mjs), against the same golden vectors the server checks, so a copy that
/// stopped matching the server fails here. The device clocks and a real reboot need an iPhone and are not exercised here.
final class OfflineChainVectorTests: XCTestCase {
    /// The vectors are read from the repository (the same file the server checks), never copied. This file sits at sdk/cordova/ios/Tests/<target>/.
    private func vectors() throws -> [String: Any] {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let url = root.appendingPathComponent("contracts/sdk/offline-proof-chain-v1-vectors.json")
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: try Data(contentsOf: url)) as? [String: Any])
    }

    private func b64(_ text: Any?) throws -> Data { try XCTUnwrap(OfflineChain.fromBase64URL(try XCTUnwrap(text as? String))) }

    func testTheSeedHashAndEveryRecordOfTheVectorsAreReproducedByTheCordovaCopy() throws {
        let v = try vectors()
        let permit = try XCTUnwrap(OfflineChain.uuidBytes(try XCTUnwrap(v["permitId"] as? String)))
        let seed = try b64(v["chainSeed"])
        XCTAssertEqual(Hashing.hex(OfflineChain.seedHash(permitId: permit, chainSeed: seed)), v["seedHashHex"] as? String)
        let key = try P256.Signing.PublicKey(derRepresentation: Data(base64Encoded: try XCTUnwrap(v["installationPublicKeySpki"] as? String))!)
        let cases = try XCTUnwrap(v["cases"] as? [[String: Any]])
        var records = 0
        for item in cases {
            for raw in try XCTUnwrap(item["items"] as? [[String: Any]]) {
                let record = OfflineChain.record(
                    permitId: permit, seq: UInt32(truncating: raw["seq"] as! NSNumber), bootCount: UInt32(truncating: raw["bootCount"] as! NSNumber),
                    elapsedNanos: UInt64(truncating: raw["elapsedRealtimeNanos"] as! NSNumber),
                    wallMillis: UInt64(truncating: raw["wallClockMillis"] as! NSNumber),
                    operationDigest: try b64(raw["operationDigest"]), prevHash: try b64(raw["prevHash"]))
                XCTAssertEqual(Hashing.hex(record), raw["recordHex"] as? String, "\(item["id"]!) seq \(raw["seq"]!)")
                XCTAssertEqual(OfflineChain.hash(of: record), try b64(raw["hash"]))
                let signature = try P256.Signing.ECDSASignature(derRepresentation: try b64(raw["signature"]))
                XCTAssertTrue(key.isValidSignature(signature, for: record), "\(item["id"]!) seq \(raw["seq"]!) signature")
                records += 1
            }
        }
        XCTAssertGreaterThan(records, 10)
    }
}
