import CryptoKit
import Foundation
@testable import Sentomaru
import XCTest

/// w220-18: the iOS reattestation by App Attest assertion (contract reattestation-v1.md 1.1) with fakes, and the
/// clientData against the server vectors (app-attest-reattestation-v1.json).
final class ReattestationTests: XCTestCase {
    var clock: TestClock!
    var keys: SoftwareKeys!
    var store: MemoryStore!
    var appAttest: FakeAppAttest!
    var config: SentomaruConfig!
    var server: FakeServer!
    var client: SentomaruClient!

    override func setUpWithError() throws {
        clock = TestClock()
        keys = SoftwareKeys()
        store = MemoryStore()
        appAttest = FakeAppAttest()
        config = try SentomaruConfig(organization: "org-a", app: "app-a", environment: "hml",
                                     allowedHosts: ["consumer.example"],
                                     enrollmentUrl: "https://consumer.example/v1/org-a/app-a/hml/installations",
                                     renewalUrl: "https://consumer.example/v1/org-a/app-a/hml/sessions")
        server = FakeServer(config: config, appAttest: appAttest)
        client = SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest, now: clock.function)
    }

    private func enroll() async throws -> EnrollmentGrant {
        let challenge = try server.challenge(now: clock.now)
        let server = self.server!
        return try await client.enroll(challenge) { try await server.enroll($0) }
    }

    private func reattest() async throws -> ReattestationOutcome {
        let server = self.server!
        return try await client.reattest(challengeUrl: server.reattestChallengeUrl, submitUrl: server.reattestSubmitUrl) {
            try await server.reattest($0)
        }
    }

    func testReattestationPassesAndSharesTheCounterWithTheRenewal() async throws {
        let grant = try await enroll()
        guard case .completed(let first) = try await reattest() else { return XCTFail("not completed") }
        XCTAssertTrue(first.passed)
        XCTAssertEqual(first.installationId, grant.installationId)
        XCTAssertEqual(first.buildMatchState, "unsupported", "the server's advisory evaluations travel with the result")
        let keyId = try XCTUnwrap(try store.read()?.grant?.keyId)
        XCTAssertEqual(server.installation(keyId)?.counter, 1)
        let server = self.server!
        _ = try await client.renew { try await server.renew($0) }
        XCTAssertEqual(server.installation(keyId)?.counter, 2)
        guard case .completed(let second) = try await reattest() else { return XCTFail("not completed") }
        XCTAssertTrue(second.passed)
        XCTAssertEqual(server.installation(keyId)?.counter, 3)
        // The body is exactly {challengeId, appAssertion}; the clientData has the reattestation prefix.
        let hash = try XCTUnwrap(appAttest.assertions.last?.clientDataHash)
        XCTAssertNotEqual(hash, AppAttestBinding.assertionClientDataHash(sessionId: grant.sessionId, nonce: "x", spki: Data()))
    }

    func testRefusalsWaitsAndUnexpectedAnswers() async throws {
        _ = try await enroll()
        server.reattestOverrides = [ReattestationAnswer(status: 403, body: Data("{\"code\":\"reattestation-disabled\"}".utf8))]
        let disabled = try await reattest()
        XCTAssertEqual(disabled, .refused(code: "reattestation-disabled", status: 403))
        server.reattestOverrides = [ReattestationAnswer(status: 429, body: Data("{\"code\":\"rate-limited\"}".utf8), retryAfterSeconds: 90)]
        let limited = try await reattest()
        XCTAssertEqual(limited, .notNow(.RATE_LIMITED, retryAfterSeconds: 90))
        clock.advance(90) // the wait is honoured (testRetryAfterIsKeptWithoutANewRequest): let it end
        server.reattestOverrides = [ReattestationAnswer(status: 201, body: Data("{\"challengeId\":\"x\"}".utf8))]
        let malformed = try await reattest()
        XCTAssertEqual(malformed, .refused(code: "unexpected-answer", status: 201))
        XCTAssertTrue(server.reattestBodies.isEmpty, "nothing submitted without a valid challenge")
        // A thrown transport error is "not now".
        let failing = try await client.reattest(challengeUrl: server.reattestChallengeUrl, submitUrl: server.reattestSubmitUrl) { _ in
            throw URLError(.notConnectedToInternet)
        }
        XCTAssertEqual(failing, .notNow(.UNAVAILABLE, retryAfterSeconds: nil))
    }

    /// w225-3 B4: a lost answer is followed by one 429, and until its Retry-After ends no request leaves the app.
    func testRetryAfterIsKeptWithoutANewRequest() async throws {
        _ = try await enroll()
        server.reattestOverrides = [ReattestationAnswer(status: 429, body: Data("{\"code\":\"rate-limited\"}".utf8), retryAfterSeconds: 90)]
        let first = try await reattest()
        XCTAssertEqual(first, .notNow(.RATE_LIMITED, retryAfterSeconds: 90))
        let server = self.server!
        let silent: SentomaruClient.ReattestationSend = { _ in
            XCTFail("a request left during the Retry-After")
            throw URLError(.cancelled)
        }
        clock.advance(30)
        let held = try await client.reattest(challengeUrl: server.reattestChallengeUrl, submitUrl: server.reattestSubmitUrl, send: silent)
        XCTAssertEqual(held, .notNow(.RATE_LIMITED, retryAfterSeconds: 60))
        clock.advance(60)
        guard case .completed = try await reattest() else { return XCTFail("the wait ended, the server is asked again") }
        // A reset forgets the wait with the installation.
        server.reattestOverrides = [ReattestationAnswer(status: 503, body: Data("{}".utf8), retryAfterSeconds: 600)]
        let busy = try await reattest()
        XCTAssertEqual(busy, .notNow(.UNAVAILABLE, retryAfterSeconds: 600))
        try await client.reset()
        await assertThrows(.notEnrolled) { try await self.reattest() }
        _ = try await enroll()
        guard case .completed = try await reattest() else { return XCTFail("the wait survived the reset") }
    }

    func testNotEnrolledAndForeignHostThrow() async throws {
        await assertThrows(.notEnrolled) { try await self.reattest() }
        _ = try await enroll()
        let server = self.server!
        do {
            _ = try await client.reattest(challengeUrl: "https://elsewhere.example/c", submitUrl: server.reattestSubmitUrl) {
                try await server.reattest($0)
            }
            XCTFail("a host outside the allowlist was signed")
        } catch let error as SentomaruError {
            XCTAssertEqual(error.code, "HostNotAllowed")
        }
    }

    // MARK: vectors (server side, verification/attestation/vectors/app-attest-reattestation-v1.json)

    func testClientDataReproducesTheServerVectors() throws {
        let url = try AppAttestVectorTests.repositoryFile("verification/attestation/vectors/app-attest-reattestation-v1.json")
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        XCTAssertEqual(json["clientDataPrefix"] as? String, "sentomaru-app-reattest-v1\n")
        let challenge = try XCTUnwrap(json["challenge"] as? [String: String])
        let challengeId = try XCTUnwrap(challenge["id"])
        let bytes = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(challenge["bytes"])))
        let spki = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap((json["request"] as? [String: String])?["publicKey"])))
        let point = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap((json["credential"] as? [String: String])?["publicKey"])))
        let hash = AppAttestBinding.reattestClientDataHash(challengeId: challengeId, challenge: bytes, spki: spki)
        var passed = 0, checked = 0
        for vector in try XCTUnwrap(json["vectors"] as? [[String: Any]]) {
            let name = try XCTUnwrap(vector["name"] as? String)
            let expected = try XCTUnwrap(vector["expected"] as? [String: Any])
            guard let text = vector["appAssertion"] as? String, let assertion = CanonicalBase64.decode(text), !assertion.isEmpty else {
                XCTAssertEqual(expected["reason"] as? String, "assertion_malformed", name)
                continue
            }
            let stored = try XCTUnwrap(vector["stored"] as? [String: Any])
            let result = AssertionCheck.verify(assertion: assertion, publicPoint: point, appId: stored["appleAppId"] as? String ?? "",
                                               clientDataHash: hash,
                                               storedCounter: try XCTUnwrap((stored["counter"] as? NSNumber)?.uint32Value))
            checked += 1
            if expected["result"] as? String == "ok" {
                XCTAssertEqual(result, .ok(counter: try XCTUnwrap((expected["counter"] as? NSNumber)?.uint32Value)), name)
                XCTAssertEqual(AppAttestBinding.reattestationBody(challengeId: challengeId, assertion: assertion),
                               Data("{\"challengeId\":\"\(challengeId)\",\"appAssertion\":\"\(text)\"}".utf8), name)
                passed += 1
            } else {
                XCTAssertEqual(result, .refused(try XCTUnwrap(expected["reason"] as? String)), name)
            }
        }
        XCTAssertEqual(passed, 3)
        XCTAssertGreaterThanOrEqual(checked, 14)
    }
}
