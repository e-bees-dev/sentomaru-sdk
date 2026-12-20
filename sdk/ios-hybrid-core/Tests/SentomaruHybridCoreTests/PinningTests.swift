import CryptoKit
import Foundation
import Sentomaru
@testable import SentomaruHybridCore
import XCTest

/// G14 (#754, iOS hybrid layers: React Native, Capacitor, Cordova): host tests (Mac, `swift test`, no device, no network). What they prove: the section is
/// parsed with the field paths of the Android `SentomaruNetworkPinsTest`; `http` and a trailing dot on a pinned host are
/// refused with the Android reason and message, before connecting, also after the expiration and on a redirect hop;
/// an unpinned host is not taken; responses and data pass through. What they do not prove: a real TLS handshake through
/// the protocol (the pin decision is the iOS SDK's `PinnedSessionDelegate`, proven in sdk/ios `PinningTests` with a lab
/// chain), each framework's glue (`RCTSetCustomNSURLSessionConfigurationProvider`, a Capacitor plugin's `URLSession.shared`),
/// a `WKWebView` (out of reach by design), a simulator or a device.
private func fakePin(_ seed: UInt8) -> String { "sha256/" + Data(SHA256.hash(data: Data([seed]))).base64EncodedString() }

private func section(host: String = "lab-pin.test", includeSubdomains: Bool = false, pins: String? = nil,
                     backups: String? = nil, expiration: String = "2027-03-31", extra: String = "") -> String {
    let p = pins ?? "\"\(fakePin(1))\""
    let b = backups ?? "\"\(fakePin(2))\""
    return """
    {"version":"1","expiration":"\(expiration)","domains":[{"host":"\(host)","includeSubdomains":\(includeSubdomains),\
    "pins":[\(p)],"backupPins":[\(b)]\(extra)}]}
    """
}

private let beforeExpiration: @Sendable () -> Date = { Date(timeIntervalSince1970: 1_800_000_000) } // 2027-01-15
private let afterExpiration: @Sendable () -> Date = { Date(timeIntervalSince1970: 1_900_000_000) } // 2030-03-17

/// The inner session's only "server" in these tests: answers from a table, counts what reached it, never touches the
/// network.
final class StubServer: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var seen: [URL] = []
    nonisolated(unsafe) static var routes: [String: (Int, [String: String], Data)] = [:]
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let url = request.url!
        let route = Self.lock.withLock { () -> (Int, [String: String], Data)? in
            Self.seen.append(url)
            return Self.routes[url.absoluteString]
        }
        guard let (status, headers, body) = route else { return client!.urlProtocol(self, didFailWithError: URLError(.cannotFindHost)) }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        if let location = headers["Location"], (300..<400).contains(status) {
            client!.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: location)!), redirectResponse: response)
            return
        }
        client!.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client!.urlProtocol(self, didLoad: body)
        client!.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class PinningTests: XCTestCase {
    override func setUp() {
        StubServer.lock.withLock { (StubServer.seen, StubServer.routes) = ([], [:]) }
        SentomaruPinnedURLProtocol.state.innerConfiguration = {
            let c = URLSessionConfiguration.ephemeral
            c.protocolClasses = [StubServer.self]
            return c
        }
    }

    override func tearDown() {
        SentomaruPinnedURLProtocol.state.uninstall()
        SentomaruPinnedURLProtocol.state.innerConfiguration = { URLSessionConfiguration.ephemeral }
    }

    private func pins(_ json: String = section(), clock: @escaping @Sendable () -> Date = beforeExpiration) throws -> SentomaruPins {
        try SentomaruHybridPinning.pins(profileSectionJson: json, clock: clock)
    }

    /// The caller's side (React Native's session, as `RCTSetCustomNSURLSessionConfigurationProvider` would build it).
    private func reactNativeSession() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        SentomaruHybridPinning.apply(to: configuration)
        return URLSession(configuration: configuration)
    }

    private func fetch(_ url: String) -> (Data?, URLResponse?, Error?) {
        let done = expectation(description: url)
        nonisolated(unsafe) var out: (Data?, URLResponse?, Error?) = (nil, nil, nil)
        reactNativeSession().dataTask(with: URL(string: url)!) { data, response, error in
            out = (data, response, error)
            done.fulfill()
        }.resume()
        wait(for: [done], timeout: 10)
        return out
    }

    private var seen: [URL] { StubServer.lock.withLock { StubServer.seen } }

    func testAMalformedSectionIsRefusedWithTheFieldPathOnly() {
        func path(_ json: String) -> String? {
            do { _ = try pins(json); return nil } catch let error as SentomaruPinsFormatError { return error.path } catch { return "other" }
        }
        let a = "\"\(fakePin(1))\""
        XCTAssertEqual("network-pinning.domains.backupPins", path(section(backups: "")))
        XCTAssertEqual("network-pinning.domains.backupPins", path(section(backups: a)))
        XCTAssertEqual("network-pinning.domains.pins", path(section(pins: "\"sha256/not-a-pin\"")))
        XCTAssertEqual("network-pinning.domains.extra", path(section(extra: ",\"extra\":1")))
        XCTAssertEqual("network-pinning.version", path(section().replacingOccurrences(of: "\"version\":\"1\"", with: "\"version\":\"2\"")))
        XCTAssertEqual("network-pinning.expiration", path(section(expiration: "2027-02-30")))
        XCTAssertEqual("network-pinning.domains.host", path(section(host: "*.lab-pin.test")))
        XCTAssertEqual("network-pinning", path("not json"))
        XCTAssertEqual("network-pinning", path("[1]"))
    }

    func testTheRefusalHasTheAndroidReasonAndMessage() throws {
        let p = try pins(section(includeSubdomains: true))
        let cleartext = try XCTUnwrap(SentomaruHybridPinning.refusal(for: URL(string: "http://lab-pin.test/x"), pins: p))
        XCTAssertEqual("cleartext", cleartext.reason)
        XCTAssertEqual("http to a pinned host was refused; nothing was sent.", cleartext.message)
        let dot = try XCTUnwrap(SentomaruHybridPinning.refusal(for: URL(string: "https://api.lab-pin.test./x"), pins: p))
        XCTAssertEqual("trailing_dot", dot.reason)
        XCTAssertEqual("A pinned host with a trailing dot was refused; nothing was sent.", dot.message)
        XCTAssertNil(SentomaruHybridPinning.refusal(for: URL(string: "https://lab-pin.test/x"), pins: p))
        XCTAssertNil(SentomaruHybridPinning.refusal(for: URL(string: "http://other.test/x"), pins: p))

        let ns = cleartext as NSError
        XCTAssertEqual(SentomaruPinningRefusedError.errorDomain, ns.domain)
        XCTAssertEqual("http to a pinned host was refused; nothing was sent.", ns.localizedDescription)
        XCTAssertEqual("cleartext", ns.userInfo["reason"] as? String)
    }

    func testOnlyAPinnedHttpOrHttpsHostIsTaken() throws {
        func taken(_ url: String) -> Bool { SentomaruPinnedURLProtocol.canInit(with: URLRequest(url: URL(string: url)!)) }
        XCTAssertFalse(taken("https://lab-pin.test/"), "nothing installed")
        SentomaruPinnedURLProtocol.install(try pins(section(includeSubdomains: true)))
        XCTAssertTrue(taken("https://lab-pin.test/"))
        XCTAssertTrue(taken("https://API.lab-pin.test/"))
        XCTAssertTrue(taken("http://lab-pin.test/"))
        XCTAssertFalse(taken("https://other.test/"))
        XCTAssertFalse(taken("https://lab-pin.test.other.test/"))
        XCTAssertFalse(taken("ws://lab-pin.test/"))
    }

    func testTheConfigurationPutsTheProtocolFirstOnce() {
        let configuration = URLSessionConfiguration.ephemeral
        SentomaruHybridPinning.apply(to: configuration)
        SentomaruHybridPinning.apply(to: configuration)
        let classes = configuration.protocolClasses ?? []
        XCTAssertTrue(classes.first == SentomaruPinnedURLProtocol.self)
        XCTAssertEqual(1, classes.filter { $0 == SentomaruPinnedURLProtocol.self }.count)
        XCTAssertTrue(SentomaruHybridPinning.sessionConfiguration().protocolClasses?.first == SentomaruPinnedURLProtocol.self)
    }

    func testHttpToAPinnedHostIsRefusedBeforeConnecting() throws {
        SentomaruPinnedURLProtocol.install(try pins())
        let (_, _, error) = fetch("http://lab-pin.test/login")
        let ns = try XCTUnwrap(error as NSError?)
        XCTAssertEqual(SentomaruPinningRefusedError.errorDomain, ns.domain)
        XCTAssertEqual("cleartext", ns.userInfo["reason"] as? String)
        XCTAssertEqual([], seen, "nothing reached the server")
    }

    func testAPinnedHostWithATrailingDotIsRefused() throws {
        SentomaruPinnedURLProtocol.install(try pins())
        let (_, _, error) = fetch("https://lab-pin.test./login")
        XCTAssertEqual("trailing_dot", (error as NSError?)?.userInfo["reason"] as? String)
        XCTAssertEqual([], seen)
    }

    func testAfterTheExpirationHttpStaysRefused() throws {
        SentomaruPinnedURLProtocol.install(try pins(clock: afterExpiration))
        XCTAssertFalse(try pins(clock: afterExpiration).isActive)
        let (_, _, error) = fetch("http://lab-pin.test/login")
        XCTAssertEqual("cleartext", (error as NSError?)?.userInfo["reason"] as? String)
        XCTAssertEqual([], seen)
    }

    func testAPinnedHttpsResponseAndItsBodyPassThrough() throws {
        StubServer.lock.withLock { StubServer.routes["https://lab-pin.test/ok"] = (200, ["X-Lab": "1"], Data("pong".utf8)) }
        SentomaruPinnedURLProtocol.install(try pins())
        let (data, response, error) = fetch("https://lab-pin.test/ok")
        XCTAssertNil(error)
        XCTAssertEqual(200, (response as? HTTPURLResponse)?.statusCode)
        XCTAssertEqual("pong", data.map { String(decoding: $0, as: UTF8.self) })
        XCTAssertEqual([URL(string: "https://lab-pin.test/ok")!], seen)
    }

    func testARedirectToHttpOnAPinnedHostIsRefusedBeforeTheHopIsSent() throws {
        StubServer.lock.withLock {
            StubServer.routes["https://lab-pin.test/start"] = (302, ["Location": "http://lab-pin.test/plain"], Data())
        }
        SentomaruPinnedURLProtocol.install(try pins())
        let (_, _, error) = fetch("https://lab-pin.test/start")
        XCTAssertEqual("cleartext", (error as NSError?)?.userInfo["reason"] as? String)
        XCTAssertEqual([URL(string: "https://lab-pin.test/start")!], seen, "the http hop never reached the server")
    }

    func testARegisteredProtocolRefusesHttpOnASharedStyleSessionAndNeverTakesItsOwnInnerRequest() throws {
        // URLSession.shared itself is process-wide and also used by XCTest, so a session with no protocolClasses of its
        // own stands for it here: `registerClass` is what reaches it, not ``SentomaruHybridPinning/apply(to:)``.
        StubServer.lock.withLock { StubServer.routes["https://lab-pin.test/ok"] = (200, [:], Data("pong".utf8)) }
        SentomaruPinnedURLProtocol.install(try pins())
        SentomaruHybridPinning.registerForSharedSession()
        defer { URLProtocol.unregisterClass(SentomaruPinnedURLProtocol.self) }
        let done = expectation(description: "shared")
        nonisolated(unsafe) var failure: Error?
        URLSession.shared.dataTask(with: URL(string: "http://lab-pin.test/login")!) { _, _, error in
            failure = error
            done.fulfill()
        }.resume()
        wait(for: [done], timeout: 10)
        XCTAssertEqual("cleartext", (failure as NSError?)?.userInfo["reason"] as? String)
        XCTAssertEqual([], seen)

        var inner = URLRequest(url: URL(string: "https://lab-pin.test/ok")!)
        let marked = (inner as NSURLRequest).mutableCopy() as! NSMutableURLRequest
        URLProtocol.setProperty(true, forKey: SentomaruPinnedURLProtocol.innerKey, in: marked)
        inner = marked as URLRequest
        XCTAssertFalse(SentomaruPinnedURLProtocol.canInit(with: inner))
        XCTAssertTrue(SentomaruPinnedURLProtocol.canInit(with: URLRequest(url: URL(string: "https://lab-pin.test/ok")!)))
    }

    func testAnHttpsRedirectOnAPinnedHostIsFollowed() throws {
        StubServer.lock.withLock {
            StubServer.routes["https://lab-pin.test/start"] = (302, ["Location": "https://lab-pin.test/end"], Data())
            StubServer.routes["https://lab-pin.test/end"] = (200, [:], Data("done".utf8))
        }
        SentomaruPinnedURLProtocol.install(try pins())
        let (data, response, error) = fetch("https://lab-pin.test/start")
        XCTAssertNil(error)
        XCTAssertEqual(200, (response as? HTTPURLResponse)?.statusCode)
        XCTAssertEqual("done", data.map { String(decoding: $0, as: UTF8.self) })
    }
}
