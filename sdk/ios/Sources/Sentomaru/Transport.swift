import Foundation
import Security

/// Never follows a redirect: the 3xx goes back to the caller, so no signed body or credential goes anywhere else.
/// When initialized with `pins`, also enforces SPKI pinning on every TLS server-trust challenge via ``PinnedSessionDelegate``.
final class RefuseRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    private let pinning: PinnedSessionDelegate?

    init(pins: SentomaruPins? = nil) {
        self.pinning = pins.map(PinnedSessionDelegate.init(pins:))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let pinning,
              challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let (disposition, credential) = pinning.decide(host: challenge.protectionSpace.host, trust: trust)
        completionHandler(disposition, credential)
    }

    func decide(host: String, trust: SecTrust) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        pinning?.decide(host: host, trust: trust) ?? (.performDefaultHandling, nil)
    }
}

enum ServerAnswer {
    /// The JSON `code` member of a refusal; "" when the body is absent, oversized or not a JSON object.
    static func code(_ body: Data?) -> String {
        guard let body, let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return "" }
        return object["code"] as? String ?? ""
    }

    /// The JSON `attestationReason` member of a refusal (the 422 `hardware-not-proven` body); "" when absent or not a string.
    static func attestationReason(_ body: Data?) -> String {
        guard let body, let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return "" }
        return object["attestationReason"] as? String ?? ""
    }
}

/// Sends the signed enrollment and renewal built by the client (the Swift twin of the Flutter plugin's
/// `EnrollmentTransport`):
/// - only to an `https` host of the allowlist, checked again here before any byte is sent;
/// - redirects never followed (a 3xx is a rejection); one send, no retry; ephemeral session (no cookies, no cache);
/// - transport failure: `URLError` (the client maps it to `networkUnavailable`); an HTTP answer that is not a valid
///   grant: `serverRejected(<reason>)`. Server bodies are never echoed in errors.
public final class SentomaruTransport: Sendable {
    public static let maxResponseBytes = 16 * 1024
    static let sessionUnavailable = "session-unavailable"
    static let installationSuspended = "installation-suspended"
    static let predecessorInvalid = "predecessor-invalid"

    /// Same shape and purpose as the Android/hybrid-core `safeServerCode` (issue Sentomaru#401): the server's own
    /// refusal code, kept only when it is this bounded kebab-case token; free text (a proxy's page, anything else)
    /// is discarded.
    static func safeServerCode(_ raw: String) -> String? {
        guard raw.count >= 3, raw.count <= 64, let first = raw.first, first.isASCII, first.isLowercase, first.isLetter else { return nil }
        for c in raw.dropFirst() where !(c == "-" || (c.isASCII && c.isNumber) || (c.isASCII && c.isLowercase && c.isLetter)) { return nil }
        return raw
    }

    /// The server's own `attestationReason` of a 422, kept only as a bounded snake_case token (same rule as the
    /// Android/hybrid-core `safeAttestationReason`): anything else (free text, a proxy page) is discarded.
    static func safeAttestationReason(_ raw: String) -> String? {
        guard raw.count >= 3, raw.count <= 64, let first = raw.first, first.isASCII, first.isLowercase, first.isLetter else { return nil }
        for c in raw.dropFirst() where !(c == "_" || (c.isASCII && c.isNumber) || (c.isASCII && c.isLowercase && c.isLetter)) { return nil }
        return raw
    }

    let allowedHosts: Set<String>
    let session: URLSession
    let sessionDelegate: RefuseRedirects

    public init(allowedHosts: Set<String>, configuration: URLSessionConfiguration = .ephemeral,
                pins: SentomaruPins? = nil) {
        self.allowedHosts = allowedHosts
        // A copy: the caller's configuration object is never changed.
        let configuration = (configuration.copy() as? URLSessionConfiguration) ?? .ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 30
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        let delegate = RefuseRedirects(pins: pins)
        self.sessionDelegate = delegate
        self.session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }

    public convenience init(config: SentomaruConfig, configuration: URLSessionConfiguration = .ephemeral,
                            pins: SentomaruPins? = nil) {
        self.init(allowedHosts: config.allowedHosts, configuration: configuration, pins: pins)
    }

    /// Enrollment and rotation (`SentomaruClient.enroll`/`rotate` `send`).
    @Sendable public func enroll(_ signed: SignedMessage) async throws -> EnrollmentGrant {
        let (status, body) = try await exchange(signed)
        return try Self.mapEnrollment(status: status, body: body)
    }

    /// J-04r renewal (`SentomaruClient.renew` `send`).
    @Sendable public func renew(_ signed: SignedMessage) async throws -> RenewedGrant {
        let (status, body) = try await exchange(signed)
        return try Self.mapRenewal(status: status, body: body)
    }

    /// w220-18 reattestation (`SentomaruClient.reattest` `send`): forwards one signed message to the consumer's route and
    /// returns the answer as it is (status, bounded body, `Retry-After` in seconds); the SDK decides what it means. An
    /// oversized body is answered as an empty one (the SDK then reports `unexpected-answer`).
    @Sendable public func reattest(_ signed: SignedMessage) async throws -> ReattestationAnswer {
        let (status, body, retryAfter) = try await exchangeWithRetryAfter(signed)
        return ReattestationAnswer(status: status, body: body ?? Data(), retryAfterSeconds: retryAfter)
    }

    func exchange(_ signed: SignedMessage) async throws -> (Int, Data?) {
        let (status, body, _) = try await exchangeWithRetryAfter(signed)
        return (status, body)
    }

    func exchangeWithRetryAfter(_ signed: SignedMessage) async throws -> (Int, Data?, Int?) {
        guard let url = URL(string: signed.targetURI), let parts = URLComponents(string: signed.targetURI) else {
            throw SentomaruError.invalidRequest(.TARGET_URI)
        }
        guard parts.scheme == "https", let host = parts.percentEncodedHost, allowedHosts.contains(host),
              parts.percentEncodedUser == nil, parts.percentEncodedPassword == nil else { throw SentomaruError.hostNotAllowed }
        var request = URLRequest(url: url)
        request.httpMethod = signed.method
        for (name, value) in signed.headers { request.setValue(value, forHTTPHeaderField: name) }
        request.httpBody = signed.body
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else {
            bytes.task.cancel()
            throw URLError(.badServerResponse)
        }
        let retryAfter = http.value(forHTTPHeaderField: "Retry-After").flatMap { Int($0) }.flatMap { (0...86400).contains($0) ? $0 : nil }
        return (http.statusCode, try await Self.readBounded(bytes), retryAfter)
    }

    /// The body, read up to `maxResponseBytes + 1` bytes and no further (the limit holds while reading, not after a
    /// full download); nil when it is larger than `maxResponseBytes`. The task is cancelled on an oversized body.
    static func readBounded(_ bytes: URLSession.AsyncBytes, limit: Int = maxResponseBytes) async throws -> Data? {
        var data = Data()
        for try await byte in bytes {
            data.append(byte)
            if data.count > limit {
                bytes.task.cancel()
                return nil
            }
        }
        return data
    }

    /// Pure mapping from an HTTP answer to a grant or a typed refusal; `body` is nil when oversized.
    public static func mapEnrollment(status: Int, body: Data?) throws -> EnrollmentGrant {
        if (200...299).contains(status) {
            guard let body, let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw SentomaruError.serverRejected(.INVALID)
            }
            func member(_ name: String) throws -> String {
                guard let value = json[name] as? String else { throw SentomaruError.serverRejected(.INVALID) }
                return value
            }
            do {
                return try EnrollmentGrant(installationId: member("installationId"), keyId: member("keyId"),
                                           sessionId: member("sessionId"), hardwareStatus: member("hardwareStatus"),
                                           attestationStatus: member("attestationStatus"))
            } catch {
                throw SentomaruError.serverRejected(.INVALID)
            }
        }
        let code = ServerAnswer.code(body)
        if status == 401 && code == predecessorInvalid { throw SentomaruError.reenrollmentRefused }
        throw SentomaruError.serverRejected(rejection(status: status, serverCode: code), serverCode: safeServerCode(code),
                                            attestationReason: safeAttestationReason(ServerAnswer.attestationReason(body)))
    }

    /// Renewal: 403 `session-unavailable` = `enrollmentRequired` (the grant is dropped), 403 `installation-suspended`
    /// = `serverRejected(.SUSPENDED)`, anything but a 200 with a valid grant = `InvalidRequest:PARAMS`.
    public static func mapRenewal(status: Int, body: Data?) throws -> RenewedGrant {
        let code = status == 403 ? ServerAnswer.code(body) : ""
        if code == sessionUnavailable { throw SentomaruError.enrollmentRequired }
        if code == installationSuspended { throw SentomaruError.serverRejected(.SUSPENDED, serverCode: safeServerCode(code)) }
        guard status == 200, let body, let text = String(data: body, encoding: .utf8) else {
            throw SentomaruError.invalidRequest(.PARAMS)
        }
        return try RenewedGrant.parse(text)
    }

    /// Same table as the Android/Flutter transport.
    public static func rejection(status: Int, serverCode: String) -> SentomaruError.Rejection {
        if status == 403 && serverCode == installationSuspended { return .SUSPENDED }
        if serverCode == "enrollment-revoked" || serverCode == "installation-revoked" { return .REVOKED }
        if serverCode == "challenge-invalid" || serverCode == "challenge-expired" { return .EXPIRED }
        if status == 409 && serverCode == "enrollment-conflict" { return .CONFLICT }
        if status == 429 || serverCode == "rate-limited" { return .RATE_LIMITED }
        if status >= 500 || serverCode.hasSuffix("-unavailable") { return .UNAVAILABLE }
        return .INVALID // 3xx (redirect refused) and every other 4xx
    }
}

/// Signs and sends the app's own `URLRequest`s (the minimal URLSession counterpart of the Android `addSentomaru`):
/// renewal before signing when due, the body frozen from `httpBody`, one resend after `403 session-expired`.
///
/// Deliberately smaller than the OkHttp/Dio interceptors (D-10a): redirects are never followed (the 3xx goes back to
/// the caller), there is no route table (the caller names the operation) and no streamed body (`httpBodyStream` is
/// refused). A host outside the allowlist is `hostNotAllowed`; nothing leaves unsigned.
public final class SentomaruURLSession: Sendable {
    public let client: SentomaruClient
    let transport: SentomaruTransport
    let session: URLSession
    /// D-10e: collects the snapshot signed in `x-sentomaru-signals` when the request has none; nil = no signals.
    let signals: SignalsCollector?
    /// Geo: the opt-in `x-sentomaru-location` header (signed when sent); nil = off, the default.
    let location: SentomaruLocationSharing?

    /// `signals` (D-10e), off by default like the Android OkHttp interceptor (review R M2): pass `SignalsCollector()` to
    /// collect the six catalog 1.0.0 capabilities anew for every signature (a resend after renewal too) and sign them, so
    /// a policy with `sensitiveOperations` sees them instead of `SIGNALS_MISSING`. nil (the default) sends no snapshot
    /// unless the request carries one.
    ///
    /// `location` (geo rule), off by default: pass `SentomaruLocationSharing.system()` and the signed requests carry the
    /// signed header `x-sentomaru-location` with the approximate position, only while the app holds the location
    /// permission. The SDK never asks for it. See the SDK location guide delivered with the integrator documentation.
    public init(client: SentomaruClient, transport: SentomaruTransport? = nil,
                configuration: URLSessionConfiguration = .default, signals: SignalsCollector? = nil,
                location: SentomaruLocationSharing? = nil, pins: SentomaruPins? = nil) {
        self.client = client
        self.transport = transport ?? SentomaruTransport(config: client.config, pins: pins)
        self.session = URLSession(configuration: configuration, delegate: RefuseRedirects(pins: pins), delegateQueue: nil)
        self.signals = signals
        self.location = location
    }

    /// A copy of `request` with the Sentomaru headers, signed for `operation`. The caller may set
    /// `x-sentomaru-operation-id`, `x-sentomaru-signals` and `x-sentomaru-location` (signed when present); `content-type`, when set, must be
    /// exactly `application/json` (it is set when absent). Any other `x-sentomaru-*` or signature header is refused.
    /// D-10e: without a caller `x-sentomaru-signals` and with a `signals` collector, its snapshot goes in it, signed (H3).
    public func signed(_ request: URLRequest, operation: String, expectedSession: String? = nil) async throws -> URLRequest {
        guard let url = request.url else { throw SentomaruError.invalidRequest(.TARGET_URI) }
        guard request.httpBodyStream == nil else { throw SentomaruError.invalidRequest(.PARAMS) }
        var optional: [String: String] = [:]
        for (name, value) in request.allHTTPHeaderFields ?? [:] {
            let lower = name.lowercased()
            if lower == "content-type" {
                if value != Profile.contentType { throw SentomaruError.invalidRequest(.HEADER_VALUE) }
            } else if Profile.optionalHeaders.contains(lower) {
                optional[lower] = value
            } else if lower == "x-sentomaru-operation" {
                if value != operation { throw SentomaruError.invalidRequest(.HEADER_VALUE) }
            } else if lower.hasPrefix("x-sentomaru-") || lower == Profile.signatureHeader ||
                lower == Profile.signatureInputHeader || lower == Profile.contentDigestHeader {
                throw SentomaruError.invalidRequest(.HEADER_NAME)
            }
        }
        // A failed renewal keeps the current grant: the request still goes out with it (Android behaviour).
        _ = try? await client.renewIfDue(send: transport.renew)
        // Collected after the renewal, right before signing: the freshest observedAt the server can see.
        if optional[Profile.signalsHeader] == nil, let signals {
            optional[Profile.signalsHeader] = try signals.snapshot().headerValue()
        }
        // Geo (opt-in): the SDK owns the header, so a caller's copy is replaced, or dropped without a position.
        // Read anew for every signature, so a revoked permission never leaves an old value behind.
        if let location { optional[Profile.locationHeader] = location.headerValue(for: operation) }
        let message = try await client.sign(method: request.httpMethod ?? "GET", targetURI: url.absoluteString,
                                            operation: operation, body: request.httpBody ?? Data(), optional: optional,
                                            expectedSession: expectedSession)
        var out = request
        if location != nil { out.setValue(nil, forHTTPHeaderField: SentomaruLocationHeader.name) }
        for (name, value) in message.headers { out.setValue(value, forHTTPHeaderField: name) }
        // No body on the wire when the signed body is empty (a GET carries none; the digest is of the empty body).
        out.httpBody = message.body.isEmpty ? nil : message.body
        return out
    }

    /// Sends `request` signed for `operation`. On `403` with `code` `session-expired` (JSON body or
    /// `Sentomaru-Error` header) it renews and resends once, re-signed with a new nonce; a failed renewal returns the
    /// original 403. The grant is marked stale first (as the OkHttp interceptor does), so a renewal that cannot run now
    /// still happens before the next signed request.
    public func data(for request: URLRequest, operation: String) async throws -> (Data, HTTPURLResponse) {
        let first = try await signed(request, operation: operation)
        let signedSession = first.value(forHTTPHeaderField: "x-sentomaru-session")
        var (data, response) = try await send(first)
        // LIFE-02: an answer to a request signed with an older grant (a logout or an account switch happened meanwhile)
        // marks, renews and resends nothing: the refusal goes back to the caller.
        if response.statusCode == 403, Self.sessionExpired(response, data), (try? await client.sessionId()) == signedSession,
           (try? await client.canRenewNow()) == true {
            if let renewed = try? await client.renewAfterExpiry(signedSession: signedSession, send: transport.renew),
               let again = try? await signed(request, operation: operation, expectedSession: renewed.sessionId) {
                (data, response) = try await send(again)
            }
        }
        return (data, response)
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        return (data, http)
    }

    static func sessionExpired(_ response: HTTPURLResponse, _ body: Data) -> Bool {
        response.value(forHTTPHeaderField: "Sentomaru-Error") == "session-expired" ||
            ServerAnswer.code(body.count > SentomaruTransport.maxResponseBytes ? nil : body) == "session-expired"
    }
}
