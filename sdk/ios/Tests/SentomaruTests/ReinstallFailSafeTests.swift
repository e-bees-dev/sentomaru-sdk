import Foundation
@testable import Sentomaru
import XCTest

/// Reinstall fail-safe (28/11/2026): the Keychain keeps the installation record and the Secure Enclave key blob after an
/// uninstall, `UserDefaults` does not. With an `installMarker`, a record without the marker is probed locally once; a
/// dead identity is cleared and the state is `.notEnrolled`. Fakes only (software keys, fake App Attest, memory store).
final class ReinstallFailSafeTests: XCTestCase {
    var clock: TestClock!
    var keys: SoftwareKeys!
    var store: MemoryStore!
    var appAttest: FakeAppAttest!
    var config: SentomaruConfig!
    var server: FakeServer!
    var suite: String!
    var defaults: UserDefaults!

    override func setUpWithError() throws {
        clock = TestClock()
        keys = SoftwareKeys()
        store = MemoryStore()
        appAttest = FakeAppAttest()
        config = try SentomaruConfig(organization: "org-a", app: "app-a", environment: "hml", allowedHosts: ["consumer.example"],
                                     enrollmentUrl: "https://consumer.example/v1/org-a/app-a/hml/installations",
                                     renewalUrl: "https://consumer.example/v1/org-a/app-a/hml/sessions")
        server = FakeServer(config: config, appAttest: appAttest)
        suite = "sentomaru-reinstall-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)
    }

    override func tearDown() { UserDefaults().removePersistentDomain(forName: suite) }

    private func makeClient(marker: UserDefaults?) -> SentomaruClient {
        SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest, now: clock.function, installMarker: marker)
    }

    @discardableResult
    private func enroll(_ client: SentomaruClient) async throws -> EnrollmentGrant {
        let challenge = try server.challenge(now: clock.now)
        let server = self.server!
        return try await client.enroll(challenge) { try await server.enroll($0) }
    }

    /// What an uninstall + reinstall does to this process's storage: new `UserDefaults`, same Keychain (store and keys).
    private func reinstall() -> UserDefaults {
        UserDefaults().removePersistentDomain(forName: suite)
        return UserDefaults(suiteName: suite)!
    }

    func testEnrollSetsTheMarkerAndALaterRunTrustsTheRecordWithoutProbing() async throws {
        let first = makeClient(marker: defaults)
        try await enroll(first)
        let probes = appAttest.assertions.count
        let second = makeClient(marker: defaults) // same install, new process
        let state = try await second.state()
        XCTAssertEqual(state, .enrolled)
        XCTAssertEqual(appAttest.assertions.count, probes, "the marker says this install wrote the record: no probe")
    }

    func testAppAttestKeyGoneAfterReinstallClearsTheRecordAndReportsNotEnrolled() async throws {
        let first = makeClient(marker: defaults)
        let grant = try await enroll(first)
        let record = try XCTUnwrap(try store.read())
        appAttest.removeKey(try XCTUnwrap(record.appAttestKeyId)) // App Attest does not vouch for the old key any more
        let fresh = makeClient(marker: reinstall())
        let state = try await fresh.state()
        XCTAssertEqual(state, .notEnrolled)
        XCTAssertNil(try store.read(), "the stale record is gone")
        XCTAssertFalse(try keys.exists(record.alias), "and so is the key it owned")
        // the next enrollment works from scratch, and sets the marker for the new identity
        let again = try await enroll(fresh)
        XCTAssertNotEqual(again.sessionId, grant.sessionId)
        let state2 = try await fresh.state()
        XCTAssertEqual(state2, .enrolled)
    }

    func testSecureEnclaveKeyGoneAfterReinstallReportsNotEnrolledNotKeyInvalidated() async throws {
        try await enroll(makeClient(marker: defaults))
        let record = try XCTUnwrap(try store.read())
        keys.lose(record.alias)
        let fresh = makeClient(marker: reinstall())
        let state = try await fresh.state()
        XCTAssertEqual(state, .notEnrolled)
        XCTAssertNil(try store.read())
    }

    func testSignAndRenewAfterReinstallAreNotEnrolledNotKeyUnavailable() async throws {
        try await enroll(makeClient(marker: defaults))
        appAttest.removeKey(try XCTUnwrap(try store.read()?.appAttestKeyId))
        let fresh = makeClient(marker: reinstall())
        let server = self.server!
        await assertThrows(.notEnrolled) { try await fresh.sign(method: "POST", targetURI: "https://consumer.example/x", operation: "o", body: Data()) }
        await assertThrows(.notEnrolled) { try await fresh.renew { try await server.renew($0) } }
    }

    func testAnOlderSdksValidRecordWithoutTheMarkerIsKeptAndMarked() async throws {
        let grant = try await enroll(makeClient(marker: nil)) // written by a build that did not write the marker
        let fresh = makeClient(marker: defaults)
        let state = try await fresh.state()
        XCTAssertEqual(state, .enrolled, "an app update keeps its enrollment")
        let session = try await fresh.sessionId()
        XCTAssertEqual(session, grant.sessionId)
        XCTAssertTrue(defaults.bool(forKey: "sentomaru_installation_present.\(config.identity)"))
    }

    func testAProbeThatCannotDecideChangesNothingAndIsRetried() async throws {
        try await enroll(makeClient(marker: nil))
        let fresh = makeClient(marker: defaults)
        appAttest.failAssertion = SentomaruError.networkUnavailable
        let state = try await fresh.state()
        XCTAssertEqual(state, .enrolled)
        XCTAssertNotNil(try store.read(), "kept")
        XCTAssertFalse(defaults.bool(forKey: "sentomaru_installation_present.\(config.identity)"), "not marked: asked again later")
        appAttest.failAssertion = nil
        let state2 = try await fresh.state()
        XCTAssertEqual(state2, .enrolled)
        XCTAssertTrue(defaults.bool(forKey: "sentomaru_installation_present.\(config.identity)"))
    }

    func testAnUnfinishedEnrollmentFromBeforeTheReinstallIsDropped() async throws {
        let first = makeClient(marker: defaults)
        server.enrollFailures = [SentomaruError.networkUnavailable]
        let challenge = try server.challenge(now: clock.now)
        let server = self.server!
        do { _ = try await first.enroll(challenge) { try await server.enroll($0) }; XCTFail("expected a failure") } catch {}
        XCTAssertNotNil(try store.read(), "a pending record with its frozen body")
        let fresh = makeClient(marker: reinstall())
        let state = try await fresh.state()
        XCTAssertEqual(state, .notEnrolled)
        XCTAssertNil(try store.read())
    }

    func testResetRemovesTheMarker() async throws {
        let client = makeClient(marker: defaults)
        try await enroll(client)
        XCTAssertTrue(defaults.bool(forKey: "sentomaru_installation_present.\(config.identity)"))
        try await client.reset()
        XCTAssertFalse(defaults.bool(forKey: "sentomaru_installation_present.\(config.identity)"))
        let state = try await client.state()
        XCTAssertEqual(state, .notEnrolled)
    }

    func testWithoutAMarkerStoreNothingChanges() async throws {
        try await enroll(makeClient(marker: nil))
        appAttest.removeKey(try XCTUnwrap(try store.read()?.appAttestKeyId))
        let state = try await makeClient(marker: nil).state()
        XCTAssertEqual(state, .enrolled, "the check is opt-in for custom clients (the live client turns it on)")
    }
}
