import XCTest
@testable import Sentomaru
@testable import SentomaruCore

/// Geo: the opt-in `x-sentomaru-location` header (format, 128-byte limit, off by default, nothing stored).
final class LocationHeaderTests: XCTestCase {
    func testFormatIsTheContractJson() {
        XCTAssertEqual(SentomaruLocationHeader.encode(SentomaruLocationFix(latitude: -23.55, longitude: -46.63, accuracyMeters: 25)),
                       "{\"latitude\":-23.55,\"longitude\":-46.63,\"accuracyMeters\":25}")
    }

    func testAccuracyRoundsUpAndIsOptional() {
        XCTAssertEqual(SentomaruLocationHeader.encode(SentomaruLocationFix(latitude: 1, longitude: 2.5, accuracyMeters: 12.2)),
                       "{\"latitude\":1,\"longitude\":2.5,\"accuracyMeters\":13}")
        XCTAssertEqual(SentomaruLocationHeader.encode(SentomaruLocationFix(latitude: 1, longitude: 2)), "{\"latitude\":1,\"longitude\":2}")
    }

    func testPlainNotationFiveDecimals() {
        XCTAssertEqual(SentomaruLocationHeader.encode(SentomaruLocationFix(latitude: 0.000012, longitude: -0.000012, accuracyMeters: 0)),
                       "{\"latitude\":0.00001,\"longitude\":-0.00001,\"accuracyMeters\":0}")
        XCTAssertEqual(SentomaruLocationHeader.encode(SentomaruLocationFix(latitude: -0.0000001, longitude: 0)), "{\"latitude\":0,\"longitude\":0}")
    }

    func testWorstCaseStaysWithin128Bytes() throws {
        let value = try XCTUnwrap(SentomaruLocationHeader.encode(SentomaruLocationFix(latitude: -89.12345, longitude: -179.12345, accuracyMeters: 99_999.5)))
        XCTAssertLessThanOrEqual(value.utf8.count, SentomaruLocationHeader.maxBytes)
        XCTAssertEqual(SentomaruLocationHeader.maxBytes, 128)
    }

    func testOutOfRangeOrNotFiniteIsLeftOut() {
        let bad: [SentomaruLocationFix] = [
            .init(latitude: 90.1, longitude: 0), .init(latitude: -90.1, longitude: 0), .init(latitude: 0, longitude: 180.1),
            .init(latitude: 0, longitude: -180.1), .init(latitude: .nan, longitude: 0), .init(latitude: 0, longitude: .infinity),
            .init(latitude: 0, longitude: 0, accuracyMeters: -1), .init(latitude: 0, longitude: 0, accuracyMeters: 100_001),
            .init(latitude: 0, longitude: 0, accuracyMeters: .nan),
        ]
        for fix in bad { XCTAssertNil(SentomaruLocationHeader.encode(fix)) }
    }

    func testOperationsLimitTheHeaderAndAFailingSourceCostsNothing() {
        let sharing = SentomaruLocationSharing(operations: ["evaluate"]) { SentomaruLocationFix(latitude: 1, longitude: 2) }
        XCTAssertNotNil(sharing.headerValue(for: "evaluate"))
        XCTAssertNil(sharing.headerValue(for: "submit"))
        XCTAssertNil(SentomaruLocationSharing { nil }.headerValue(for: "evaluate"))
    }
}

final class SignedLocationTests: XCTestCase {
    var server: FakeServer!
    var client: SentomaruClient!

    override func setUp() async throws {
        let config = try SentomaruConfig(organization: "org-a", app: "app-a", environment: "hml", allowedHosts: ["consumer.example"],
                                         enrollmentUrl: "https://consumer.example/v1/org-a/app-a/hml/installations")
        let appAttest = FakeAppAttest()
        server = FakeServer(config: config, appAttest: appAttest)
        client = SentomaruClient(config: config, keys: SoftwareKeys(), store: MemoryStore(), appAttest: appAttest, now: { Date() })
        let challenge = try server.challenge(now: Date())
        let server = self.server!
        _ = try await client.enroll(challenge) { try await server.enroll($0) }
    }

    func helper(_ location: SentomaruLocationSharing?) -> SentomaruURLSession {
        SentomaruURLSession(client: client, transport: SentomaruTransport(allowedHosts: ["consumer.example"]), location: location)
    }

    func request() -> URLRequest {
        var request = URLRequest(url: URL(string: "https://consumer.example/api/avaliacoes")!)
        request.httpMethod = "POST"
        request.httpBody = Data("{\"a\":1}".utf8)
        return request
    }

    func testAbsentByDefault() async throws {
        let signed = try await helper(nil).signed(request(), operation: "evaluate")
        XCTAssertNil(signed.value(forHTTPHeaderField: "x-sentomaru-location"))
    }

    func testPresentWithOptInAndCoveredBySignature() async throws {
        let sharing = SentomaruLocationSharing { SentomaruLocationFix(latitude: -23.55, longitude: -46.63, accuracyMeters: 25) }
        let signed = try await helper(sharing).signed(request(), operation: "evaluate")
        XCTAssertEqual(signed.value(forHTTPHeaderField: "x-sentomaru-location"),
                       "{\"latitude\":-23.55,\"longitude\":-46.63,\"accuracyMeters\":25}")
        XCTAssertTrue(try XCTUnwrap(signed.value(forHTTPHeaderField: "Signature-Input")).contains("x-sentomaru-location"))
    }

    func testOptInWithoutPositionSendsNothing() async throws {
        let signed = try await helper(SentomaruLocationSharing { nil }).signed(request(), operation: "evaluate")
        XCTAssertNil(signed.value(forHTTPHeaderField: "x-sentomaru-location"))
    }

    func testSharingOffCoversTheHeaderTheCallerSet() async throws {
        var own = request()
        own.setValue("{\"latitude\":0,\"longitude\":0}", forHTTPHeaderField: "x-sentomaru-location")
        let signed = try await helper(nil).signed(own, operation: "evaluate")
        XCTAssertEqual(signed.value(forHTTPHeaderField: "x-sentomaru-location"), "{\"latitude\":0,\"longitude\":0}")
        XCTAssertTrue(try XCTUnwrap(signed.value(forHTTPHeaderField: "Signature-Input")).contains("\"x-sentomaru-location\""))
    }

    /// A source that answers nil (permission denied or revoked): no header, not covered, no old or caller value.
    func testRevokedPermissionLeavesNothingBehind() async throws {
        final class Switch: @unchecked Sendable { var granted = false }
        let permission = Switch()
        let helper = helper(SentomaruLocationSharing { permission.granted ? SentomaruLocationFix(latitude: 1, longitude: 2) : nil })
        var spoof = request()
        spoof.setValue("{\"latitude\":0,\"longitude\":0}", forHTTPHeaderField: "X-Sentomaru-Location")
        for state in [false, true, false] {
            permission.granted = state
            let signed = try await helper.signed(spoof, operation: "evaluate")
            XCTAssertEqual(signed.value(forHTTPHeaderField: "x-sentomaru-location"), state ? "{\"latitude\":1,\"longitude\":2}" : nil)
            XCTAssertEqual(try XCTUnwrap(signed.value(forHTTPHeaderField: "Signature-Input")).contains("x-sentomaru-location"), state)
        }
    }

    func testPositionIsReadAnewForEverySignatureAndKeptOnlyInMemory() async throws {
        final class Counter: @unchecked Sendable { var n = 0 }
        let counter = Counter()
        let sharing = SentomaruLocationSharing { counter.n += 1; return SentomaruLocationFix(latitude: Double(counter.n), longitude: 0) }
        let helper = helper(sharing)
        let first = try await helper.signed(request(), operation: "evaluate").value(forHTTPHeaderField: "x-sentomaru-location")
        let second = try await helper.signed(request(), operation: "evaluate").value(forHTTPHeaderField: "x-sentomaru-location")
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(counter.n, 2)
    }
}
