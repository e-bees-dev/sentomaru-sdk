import Foundation

/// C-03 (iOS port of the Flutter plugin's `sentomaru_pins.dart`): why a connection to a pinned host failed (the
/// vocabulary of the Android `SentomaruTransportEvent`, D-07d).
public enum SentomaruTransportEventReason: String, Sendable {
    /// The TLS handshake completed, but the SHA-256 of the leaf's `SubjectPublicKeyInfo` is in neither `pins` nor
    /// `backupPins` (decided here; `URLSession` is told to cancel before any byte of the request is written).
    case pinMismatch = "pin_mismatch"
    /// The TLS stack refused the certificate before the pin was looked at (unknown CA, expired, wrong name).
    case tlsUntrusted = "tls_untrusted"
    /// Any other TLS failure of the handshake.
    case tlsOther = "tls_other"
}

/// C-03 (0.16.0 parity): an INFORMATIVE, local event of a failed connection to a pinned host, never a verdict;
/// nothing is stored or sent to any server (D-07x9). Closed vocabulary and no PII: `host` is the `host` of the
/// profile section that matched (never the subdomain actually requested), and there is no IP, port, URL, path,
/// header, certificate, presented key, time, installation or device id.
public struct SentomaruTransportEvent: Sendable, Equatable {
    public static let kind = "transport"
    public static let type = "pin_failure"

    public let reason: SentomaruTransportEventReason
    public let host: String
    public let sequence: Int
}

/// Why a `network-pinning` profile section could not be parsed. The path is the same field path the CLI's own
/// `detail` uses (`network-pinning.domains.pins`, ...) and never a value of the profile.
public struct SentomaruPinsFormatError: Error, Equatable, CustomStringConvertible {
    public let path: String
    public init(_ path: String) { self.path = path }
    public var description: String { path }
}

/// One `domains[]` entry of the `network-pinning` v1 section (`contracts/devsecops/cli-v1.md#network-pinning-d-07`).
public struct SentomaruPinnedDomain: Sendable, Equatable {
    /// Exact lowercase DNS name (no wildcard, port, trailing dot or IP).
    public let host: String
    public let includeSubdomains: Bool
    /// Keys accepted today (`sha256/<base64>`): the served one and, during a rotation, the next one.
    public let pins: [String]
    /// Keys accepted and not yet served by any certificate.
    public let backupPins: [String]
    private let accepted: Set<String>

    init(host: String, includeSubdomains: Bool, pins: [String], backupPins: [String]) {
        (self.host, self.includeSubdomains, self.pins, self.backupPins) = (host, includeSubdomains, pins, backupPins)
        accepted = Set(pins).union(backupPins)
    }

    /// True when `pin` (`sha256/<base64>`) is in `pins` or `backupPins`.
    public func accepts(_ pin: String) -> Bool { accepted.contains(pin) }
}

/// C-03 (iOS port of the Flutter plugin's `SentomaruPins`): the pins of the `network-pinning` v1 section of the
/// `protect` profile, for an iOS app's own `URLSession` (``PinnedSessionDelegate``) — the CLI's `network-pinning`
/// control only edits an AAB (Android); on iOS there is no equivalent build-time step (network pinning doc,
/// "iOS"), so an app that wants this reads the same profile section at run time, the same way the Flutter plugin's
/// Dart side already does because `dart:io` does not read the `network_security_config` either.
///
/// Built from the same section the CLI validates for Android, with the same structural rules (closed section and
/// domains, `version` `1`, calendar date, 1 to 16 domains without a repeated host, host pattern, explicit
/// `includeSubdomains`, canonical `sha256/` pins, backup required, no pin in both lists, at most 16 pins per domain).
/// What this does NOT check, unlike the CLI: an `expiration` already past or more than 180 days ahead, because at
/// run time the device clock is not the clock of the build. A past expiration is the field case "app never
/// updated": the pin-set is simply inactive (fail open by design).
///
/// `expiration` is midnight **UTC** of that calendar day (unlike Android/Flutter, which use the device's own time
/// zone — `Calendar`/`DateComponents` read the device zone for the *parts* of a date but this type fixes UTC for the
/// comparison itself, the simplest unambiguous choice for a first iOS port; revisit if parity with the device-local
/// cutoff the other platforms use turns out to matter): pins are checked while `now <= expiration`.
public final class SentomaruPins: @unchecked Sendable {
    public let expiration: String
    public let domains: [SentomaruPinnedDomain]
    private let expiresAt: Date
    private let clock: @Sendable () -> Date
    private let lock = NSLock()
    private var sequence = 0
    private var buffered: [SentomaruTransportEvent] = []

    /// Called synchronously, on whatever thread the TLS challenge was handled on, right after the event is
    /// recorded — set before installing the delegate on a `URLSession` if a live reaction is wanted (logging,
    /// metrics). Plain Swift (not `async`) on purpose: `URLSessionDelegate` callbacks are not async contexts, and a
    /// local, informative event (D-07x9) does not need one.
    public var onEvent: (@Sendable (SentomaruTransportEvent) -> Void)?

    private init(expiration: String, expiresAt: Date, domains: [SentomaruPinnedDomain], clock: @escaping @Sendable () -> Date) {
        self.expiration = expiration
        self.expiresAt = expiresAt
        self.domains = domains
        self.clock = clock
    }

    /// Every event recorded so far, oldest first (a snapshot; later events are not reflected in an array already
    /// returned). For tests, or an app that polls instead of reacting live through ``onEvent``.
    public func recentEvents() -> [SentomaruTransportEvent] { lock.withLock { buffered } }

    /// The `network-pinning` section of the `protect` profile, decoded (`profile["controls"]["network-pinning"]`,
    /// `[String: Any]` from `JSONSerialization`). `clock` exists for tests of the expiration.
    public static func fromProfileSection(_ section: Any?, clock: @escaping @Sendable () -> Date = Date.init) throws -> SentomaruPins {
        let s = try closedMap(section, ["version", "expiration", "domains"], "network-pinning")
        guard let version = s["version"] as? String, version == "1" else { throw SentomaruPinsFormatError("network-pinning.version") }
        guard let expirationText = s["expiration"] as? String, let expiresAt = parseDate(expirationText) else {
            throw SentomaruPinsFormatError("network-pinning.expiration")
        }
        guard let rawDomains = s["domains"] as? [Any], !rawDomains.isEmpty, rawDomains.count <= 16 else {
            throw SentomaruPinsFormatError("network-pinning.domains")
        }
        var domains: [SentomaruPinnedDomain] = []
        for raw in rawDomains {
            let d = try closedMap(raw, ["host", "includeSubdomains", "pins", "backupPins"], "network-pinning.domains")
            guard let host = d["host"] as? String, host.count <= 253, hostPattern.matches(host) else {
                throw SentomaruPinsFormatError("network-pinning.domains.host")
            }
            guard let includeSubdomains = d["includeSubdomains"] as? Bool else {
                throw SentomaruPinsFormatError("network-pinning.domains.includeSubdomains")
            }
            let pins = try pinList(d["pins"], "network-pinning.domains.pins")
            let backups = try pinList(d["backupPins"], "network-pinning.domains.backupPins")
            // Same order as the CLI (NetworkPinning.kt): the total before the overlap, the repeated host after all domains.
            guard pins.count + backups.count <= 16 else { throw SentomaruPinsFormatError("network-pinning.domains.pins") }
            guard !backups.contains(where: pins.contains) else { throw SentomaruPinsFormatError("network-pinning.domains.backupPins") }
            domains.append(SentomaruPinnedDomain(host: host, includeSubdomains: includeSubdomains, pins: pins, backupPins: backups))
        }
        guard Set(domains.map(\.host)).count == domains.count else { throw SentomaruPinsFormatError("network-pinning.domains") }
        return SentomaruPins(expiration: expirationText, expiresAt: expiresAt, domains: domains, clock: clock)
    }

    /// True while the pin-set is checked (`now <= expiration`, midnight UTC).
    public var isActive: Bool { clock() <= expiresAt }

    /// The domain entry governing `host` (exact entry first, else the longest `includeSubdomains` parent), or nil
    /// for a host the section does not name. One trailing dot is ignored, so `host.` cannot step around its entry.
    public func domainFor(_ host: String) -> SentomaruPinnedDomain? {
        var h = host.lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        var best: SentomaruPinnedDomain?
        for d in domains {
            if d.host == h { return d }
            if d.includeSubdomains, h.hasSuffix("." + d.host), best == nil || d.host.count > best!.host.count { best = d }
        }
        return best
    }

    /// Records one event and calls ``onEvent`` with it (internal: not part of the public pin-checking surface, so
    /// nothing outside ``PinnedSessionDelegate`` can inject one).
    func report(_ reason: SentomaruTransportEventReason, _ domain: SentomaruPinnedDomain) {
        let event: SentomaruTransportEvent = lock.withLock {
            sequence += 1
            let event = SentomaruTransportEvent(reason: reason, host: domain.host, sequence: sequence)
            buffered.append(event)
            return event
        }
        onEvent?(event)
    }

    private static let hostPattern = try! NSRegularExpression(
        pattern: "^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private static let pinPattern = try! NSRegularExpression(pattern: "^sha256/[A-Za-z0-9+/]{43}=$")
    private static let datePattern = try! NSRegularExpression(pattern: "^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

    private static func closedMap(_ raw: Any?, _ fields: Set<String>, _ path: String) throws -> [String: Any] {
        guard let map = raw as? [String: Any] else { throw SentomaruPinsFormatError(path) }
        // As the CLI: the first unknown field in sorted order, by name only when it is a short field name.
        let unknown = map.keys.filter { !fields.contains($0) }.sorted()
        if let first = unknown.first {
            throw SentomaruPinsFormatError("\(path).\(fieldPattern.matches(first) ? first : "unknown-field")")
        }
        for f in fields where map[f] == nil { throw SentomaruPinsFormatError("\(path).\(f)") }
        return map
    }

    private static let fieldPattern = try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{1,64}$")

    private static func pinList(_ raw: Any?, _ path: String) throws -> [String] {
        guard let list = raw as? [Any], !list.isEmpty else { throw SentomaruPinsFormatError(path) }
        var out: [String] = []
        for p in list {
            guard let pin = p as? String, pinPattern.matches(pin), !out.contains(pin), isCanonical(pin) else { throw SentomaruPinsFormatError(path) }
            out.append(pin)
        }
        return out
    }

    /// Strict base64: 32 bytes whose re-encoding is the same text (the last character leaves the 2 spare bits zero).
    private static func isCanonical(_ pin: String) -> Bool {
        let b64 = String(pin.dropFirst("sha256/".count))
        guard let bytes = Data(base64Encoded: b64) else { return false }
        return bytes.count == 32 && bytes.base64EncodedString() == b64
    }

    private static func parseDate(_ text: String) -> Date? {
        guard datePattern.matches(text) else { return nil }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let parts = text.split(separator: "-").map { Int($0)! }
        var components = DateComponents()
        (components.year, components.month, components.day) = (parts[0], parts[1], parts[2])
        guard let date = calendar.date(from: components) else { return nil }
        let back = calendar.dateComponents([.year, .month, .day], from: date)
        guard back.year == parts[0], back.month == parts[1], back.day == parts[2] else { return nil }
        return date
    }
}

private extension NSRegularExpression {
    /// Whole-string match: `^...$` alone can still match a substring of a multi-line text, so this also checks the
    /// match spans every UTF-16 unit of `text`.
    func matches(_ text: String) -> Bool {
        guard let match = firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) else { return false }
        return match.range.length == text.utf16.count
    }
}
