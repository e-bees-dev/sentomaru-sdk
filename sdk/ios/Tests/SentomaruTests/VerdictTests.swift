import Foundation
@testable import Sentomaru
import XCTest

/// The verdict against `verification/sdk/vectors/verdict-v1-vectors.json`.
final class VerdictTests: XCTestCase {
    func testVectors() throws {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("verification/sdk/vectors/verdict-v1-vectors.json")
        let file = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(file["cases"] as? [[String: Any]])
        XCTAssertGreaterThan(cases.count, 50)
        for c in cases {
            let name = c["name"] as? String ?? ""
            let got: SentomaruVerdict?
            if let error = c["error"] as? String {
                got = SentomaruVerdict.fromErrorCode(error)
            } else {
                let body = try (c["body"] as? [String: Any]).map { try JSONSerialization.data(withJSONObject: $0) }
                got = SentomaruVerdict.fromResponse(statusCode: c["status"] as? Int ?? 0, body: body, route: c["route"] as? String, presenceExpected: c["presence"] as? Bool ?? false)
            }
            guard let want = c["expect"] as? [String: String] else {
                XCTAssertNil(got, name)
                continue
            }
            XCTAssertEqual(got?.outcome.rawValue, want["outcome"], name)
            XCTAssertEqual(got?.type, want["type"], name)
            XCTAssertEqual(got?.retry, want["retry"], name)
            XCTAssertEqual(got?.type == nil, got?.message() == nil, name)
        }
    }
}
