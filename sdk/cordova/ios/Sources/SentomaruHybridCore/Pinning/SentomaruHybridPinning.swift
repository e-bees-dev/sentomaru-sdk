import Foundation
import Sentomaru

/// G14 (#754, iOS hybrid layers): a request to a pinned host refused before any byte of it was written. The twin of the
/// Android `SentomaruPinningRefusedException` (`android/.../SentomaruNetworkPins.kt`): the same closed `reason`
/// (`cleartext`, `trailing_dot`) and the same message text. As an `NSError` (what the caller's `URLSession` reports): domain ``errorDomain``, `localizedDescription` the message, `userInfo["reason"]` the reason.
public struct SentomaruPinningRefusedError: Error, Equatable, CustomNSError, LocalizedError, Sendable {
    public static let errorDomain = "br.com.ebees.sentomaru.hybrid.SentomaruPinningRefused"

    public let reason: String
    public let message: String

    static let cleartext = SentomaruPinningRefusedError(reason: "cleartext", message: "http to a pinned host was refused; nothing was sent.")
    static let trailingDot = SentomaruPinningRefusedError(
        reason: "trailing_dot", message: "A pinned host with a trailing dot was refused; nothing was sent.")

    public var errorCode: Int { reason == "cleartext" ? 1 : 2 }
    public var errorUserInfo: [String: Any] { [NSLocalizedDescriptionKey: message, "reason": reason] }
    public var errorDescription: String? { message }
}

/// G14 (#754): the `network-pinning` v1 section of the `protect` profile (the same JSON the Android
/// `SentomaruNetworkPins` of sdk/hybrid-core takes) applied to a `URLSession` of an iOS hybrid app, through
/// ``SentomaruPinnedURLProtocol``. Shared by the React Native, Capacitor and Cordova iOS layers (and usable by a KMP or
/// native iOS app that links SentomaruHybridCore). Two ways in:
/// - a session the app or its framework configures: ``sessionConfiguration()`` or ``apply(to:)``. React Native iOS, in
///   the `AppDelegate` before it starts:
///   ```swift
///   try SentomaruHybridPinning.install(profileSectionJson: networkPinningSectionJson)
///   RCTSetCustomNSURLSessionConfigurationProvider { SentomaruHybridPinning.sessionConfiguration() }
///   ```
/// - `URLSession.shared` (where a framework's native HTTP uses it): ``registerForSharedSession()``, which calls
///   `URLProtocol.registerClass`. Sessions with their own configuration do not consult registered classes.
/// Never JavaScript `fetch`/`XMLHttpRequest` inside a `WKWebView` (Capacitor and Cordova pages): WebKit runs them in its
/// own network process, outside every `URLProtocol` of the app.
///
/// For a pinned host, the protocol:
/// - always (also after the expiration), refuses `http` and the host written with a trailing dot before connecting,
///   with ``SentomaruPinningRefusedError``, on the first request and on every redirect hop (as the Android interceptors);
/// - while the pin-set is active, runs the request on its own `URLSession` whose TLS server-trust challenge is decided by
///   the iOS SDK's `PinnedSessionDelegate` (the system trust first, then the leaf's SPKI against `pins` and
///   `backupPins`); a mismatch cancels the challenge before any request byte is written, and `URLSession` reports its
///   own cancellation error (as Android reports OkHttp's own `SSLPeerUnverifiedException`), with a `pin_mismatch` or
///   `tls_untrusted` event in `SentomaruPins.recentEvents()`.
/// A host the section does not name is not touched (`canInit` is false). The pins are parsed by the iOS SDK's
/// `SentomaruPins` (same structure rules as Android and the CLI); its expiration is midnight UTC, not the device zone
/// Android uses.
public enum SentomaruHybridPinning {
    /// Parses the section as JSON text. A malformed section throws `SentomaruPinsFormatError` whose `path` is the field
    /// path (the message of the Android `IllegalArgumentException`), never a value; text that is not a JSON object is
    /// `network-pinning`, as on Android. A past expiration is accepted: it only leaves the pin-set inactive.
    public static func pins(profileSectionJson json: String, clock: @escaping @Sendable () -> Date = Date.init) throws -> SentomaruPins {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data), object is [String: Any] else {
            throw SentomaruPinsFormatError("network-pinning")
        }
        return try SentomaruPins.fromProfileSection(object, clock: clock)
    }

    /// Parses the section and makes it the one ``SentomaruPinnedURLProtocol`` applies (a later call replaces it).
    @discardableResult
    public static func install(profileSectionJson json: String) throws -> SentomaruPins {
        let parsed = try pins(profileSectionJson: json)
        SentomaruPinnedURLProtocol.install(parsed)
        return parsed
    }

    /// Registers ``SentomaruPinnedURLProtocol`` for `URLSession.shared` (and `NSURLConnection`), for a framework whose
    /// native HTTP uses the shared session. Call ``install(profileSectionJson:)`` first; registering twice is harmless.
    public static func registerForSharedSession() {
        URLProtocol.registerClass(SentomaruPinnedURLProtocol.self)
    }

    /// `URLSessionConfiguration.default` with ``SentomaruPinnedURLProtocol`` first, for
    /// `RCTSetCustomNSURLSessionConfigurationProvider` or the app's own session.
    public static func sessionConfiguration() -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.default
        apply(to: configuration)
        return configuration
    }

    /// Puts ``SentomaruPinnedURLProtocol`` first in `configuration.protocolClasses` (once).
    public static func apply(to configuration: URLSessionConfiguration) {
        let others = (configuration.protocolClasses ?? []).filter { $0 != SentomaruPinnedURLProtocol.self }
        configuration.protocolClasses = [SentomaruPinnedURLProtocol.self] + others
    }

    /// Why `url` must not be sent under `pins` (nil: it may): `http` to a pinned host, or a pinned host with a trailing
    /// dot. Independent of the expiration, as on Android.
    static func refusal(for url: URL?, pins: SentomaruPins) -> SentomaruPinningRefusedError? {
        guard let url, let host = url.host, pins.domainFor(host) != nil else { return nil }
        if url.scheme?.lowercased() != "https" { return .cleartext }
        if host.hasSuffix(".") { return .trailingDot }
        return nil
    }
}
