import Foundation
@testable import Sentomaru
import XCTest

/// #638: the classifier against `contracts/sdk/gate-refusals-v1-vectors.json`.
final class RefusalTests: XCTestCase {
    func testVectors() throws {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("contracts/sdk/gate-refusals-v1-vectors.json")
        let file = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(file["cases"] as? [[String: Any]])
        XCTAssertGreaterThan(cases.count, 25)
        for c in cases {
            let name = c["name"] as? String ?? ""
            let body: Data?
            if let object = c["body"] as? [String: Any] {
                body = try JSONSerialization.data(withJSONObject: object)
            } else {
                body = (c["body"] as? String).map { Data($0.utf8) }
            }
            let got = SentomaruRefusal.fromResponse(statusCode: c["status"] as? Int ?? 0, body: body, route: c["route"] as? String, presenceExpected: c["presence"] as? Bool ?? false)
            guard let want = c["expect"] as? [String: String] else {
                XCTAssertNil(got, name)
                continue
            }
            XCTAssertEqual(got?.type, want["type"], name)
            XCTAssertEqual(got?.retry, want["retry"], name)
            XCTAssertEqual(got?.challengeKind, want["challengeKind"], name)
        }
    }

    func testTextsAndDetails() throws {
        let down = try XCTUnwrap(SentomaruRefusal.fromResponse(statusCode: 503, body: Data(#"{"code":"integrity-unavailable"}"#.utf8)))
        XCTAssertTrue(down.message().contains("Nada foi enviado"))
        XCTAssertTrue(down.message(locale: "en").contains("Nothing was sent"))
        XCTAssertEqual(down.message(overrides: ["integrityUnavailable": "x"]), "x")
        XCTAssertEqual(down.supportCode, "SM-H503")
        XCTAssertEqual(SentomaruRefusal.fromResponse(statusCode: 429, body: nil, retryAfterHeader: "30")?.retryAfterSeconds, 30)
    }

    func testEveryTypeHasBothTexts() {
        for type in SentomaruRefusalTable.retry.keys {
            XCTAssertNotNil(SentomaruRefusalTable.textsPt[type], type)
            XCTAssertNotNil(SentomaruRefusalTable.textsEn[type], type)
        }
    }
}
