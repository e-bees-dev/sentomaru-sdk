import Foundation
@testable import SentomaruCore
import XCTest

/// The shared location vectors: this core produces the same signature base and Signature-Input, byte for byte, with the
/// position covered when present and absent from both otherwise. ECDSA is randomized: signatures are not compared.
final class LocationSignatureVectorsTests: XCTestCase {
    func testSignatureBaseAndInputMatchTheSharedVectors() throws {
        let url = Repository.root.appendingPathComponent("contracts/sdk/location-signature-v1-vectors.json")
        let file = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let created = try XCTUnwrap(file["created"] as? Int64)
        let uri = try XCTUnwrap(file["uri"] as? String)
        let body = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(file["bodyBase64"] as? String)))
        var checked = 0
        for item in try XCTUnwrap(file["cases"] as? [[String: Any]]) {
            guard let base = item["signatureBase"] as? String, let name = item["name"] as? String,
                  let wire = item["headers"] as? [String: String], let input = wire["Signature-Input"] else { continue }
            let headers = wire.filter { (Profile.callerHeaders + Profile.optionalHeaders).contains($0.key) && input.contains("\"\($0.key)\"") }
            func quoted(_ key: String) throws -> String {
                String(try XCTUnwrap(input.components(separatedBy: "\(key)=\"").last?.split(separator: "\"").first))
            }
            let params = try SignatureParams(created: created, expires: created + 60, nonce: try quoted("nonce"), keyId: try quoted("keyid"))
            let signed = try MessageSigner.sign(try FrozenRequest(method: "POST", targetURI: uri, headers: headers, body: body),
                                                params: params) { _ in Data(count: Profile.signatureBytes) }
            XCTAssertEqual(signed.header(Profile.signatureInputHeader), input, name)
            XCTAssertEqual(signed.signatureBase, Data(base.utf8), name)
            XCTAssertEqual(headers[Profile.locationHeader] != nil, name != "unsigned", name)
            checked += 1
        }
        XCTAssertEqual(checked, 3)
    }
}
