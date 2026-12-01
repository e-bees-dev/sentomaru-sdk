import Foundation
import Security

/// C-03 (iOS port of the Flutter plugin's `PinnedConnectionFactory`, for a native/`URLSession` app instead of
/// `dart:io`'s `HttpClient`): checks a pinned host's server trust challenge BEFORE `URLSession` writes any request
/// byte — `urlSession(_:didReceive:completionHandler:)` fires during the TLS handshake, same guarantee the Dart side
/// documents ("no byte of the request is written" before the pin decision).
///
/// Install on the app's **own** `URLSession` (never `SentomaruTransport`'s, which only talks to the enrollment host
/// and has its own delegate already): `URLSession(configuration: .default, delegate: PinnedSessionDelegate(pins:
/// pins), delegateQueue: nil)`. Only hosts named by `pins` are affected; every other host gets the system's default
/// handling, exactly as without this delegate.
///
/// **What this does NOT do, unlike the Android `network_security_config` and the Flutter `connectionFactory`:**
/// refuse plain `http://` to a pinned host, or a connection made through a configured proxy, before connecting.
/// `URLSessionDelegate` has no hook that fires for a non-TLS connection or that exposes "this request is going
/// through a proxy" ahead of the handshake — `urlSession(_:didReceive:)` only fires for a genuine TLS server-trust
/// challenge, which a cleartext request never raises. The SPKI check itself still catches a TLS-terminating
/// man-in-the-middle proxy that presents its own trusted certificate (the most common real risk a proxy poses here),
/// because the challenge always carries the certificate actually presented for the target host; what is not covered
/// is an app that is itself misconfigured to call `http://` on a pinned host, which this delegate never sees at all.
public final class PinnedSessionDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let pins: SentomaruPins

    public init(pins: SentomaruPins) {
        self.pins = pins
    }

    public func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let (disposition, credential) = decide(host: challenge.protectionSpace.host, trust: trust)
        completionHandler(disposition, credential)
    }

    /// The pin decision itself, split out from ``urlSession(_:didReceive:completionHandler:)`` so it can be tested
    /// with a `SecTrust` built directly from a lab certificate chain (`PinningTests.swift`) — `URLProtectionSpace`
    /// has no public initializer that carries a `serverTrust`, so the delegate method itself cannot be driven from a
    /// test without a real TLS handshake, but the decision it makes from a `(host, trust)` pair can.
    func decide(host: String, trust: SecTrust) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let domain = pins.domainFor(host), pins.isActive else {
            // Unpinned host, or an expired pin-set going back to system trust (fail open by design, same as
            // Android/Flutter): the system decides, exactly as it would without this delegate.
            return (.performDefaultHandling, nil)
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            pins.report(.tlsUntrusted, domain)
            return (.cancelAuthenticationChallenge, nil)
        }
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
            pins.report(.tlsUntrusted, domain)
            return (.cancelAuthenticationChallenge, nil)
        }
        let der = [UInt8](SecCertificateCopyData(leaf) as Data)
        guard let pin = SPKI.pin(der), domain.accepts(pin) else {
            pins.report(.pinMismatch, domain)
            return (.cancelAuthenticationChallenge, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }
}
