import Foundation
#if canImport(CoreLocation)
import CoreLocation
#endif

/// One position, as the operating system gave it. Held in memory only; the SDK never stores or logs it.
public struct SentomaruLocationFix: Sendable, Equatable {
    public let latitude: Double
    public let longitude: Double
    /// Horizontal accuracy in meters as the OS reports it; nil when unknown.
    public let accuracyMeters: Double?

    public init(latitude: Double, longitude: Double, accuracyMeters: Double? = nil) {
        self.latitude = latitude
        self.longitude = longitude
        self.accuracyMeters = accuracyMeters
    }
}

/// #816 Fatia 4: iOS 15+ `CLLocation.sourceInformation` flags, passed by the app (the SDK never requests location permission).
/// `isProducedByAccessory` fires for Apple CarPlay and legitimate external Bluetooth GPS — it MUST map to `UNKNOWN`
/// (`external_accessory`), NEVER `DETECTED`. Only `isSimulatedBySoftware == true` maps to `DETECTED` (`software_simulated`).
public struct SentomaruLocationSourceFlags: Sendable, Equatable {
    public let isSimulatedBySoftware: Bool
    public let isProducedByAccessory: Bool

    public init(isSimulatedBySoftware: Bool, isProducedByAccessory: Bool) {
        self.isSimulatedBySoftware = isSimulatedBySoftware
        self.isProducedByAccessory = isProducedByAccessory
    }

    #if canImport(CoreLocation)
    @available(iOS 15.0, macOS 12.0, *)
    public init?(location: CLLocation) {
        guard let info = location.sourceInformation else { return nil }
        self.isSimulatedBySoftware = info.isSimulatedBySoftware
        self.isProducedByAccessory = info.isProducedByAccessory
    }
    #endif
}

/// Geo rule (the geo condition of the Sentomaru policy contract), opt-in and OFF by default: pass a
/// `SentomaruLocationSharing` as `location:` to `SentomaruURLSession` and the signed requests carry the header
/// `x-sentomaru-location` with the approximate position of the device. The header is a declaration of the app: the request
/// signature covers it (integrity in transit only) and it never proves where the user is. A simulated location is not detected by the server.
///
/// The SDK never asks for the location permission and never adds `NSLocationWhenInUseUsageDescription`: the app decides,
/// explains it to the user and asks. `operations` limits the header to the named operations (nil = every signed one).
public struct SentomaruLocationSharing: Sendable {
    /// A fix older than this is not sent.
    public static let defaultMaxAge: TimeInterval = 15 * 60

    let source: @Sendable () -> SentomaruLocationFix?
    let operations: Set<String>?

    /// `source` returns the position or nil (no permission, no recent fix). It must not block.
    public init(operations: Set<String>? = nil, source: @escaping @Sendable () -> SentomaruLocationFix?) {
        self.operations = operations
        self.source = source
    }

    #if canImport(CoreLocation)
    /// The system position (`CLLocationManager.location`: the last fix the OS already has, no request, no updates, no
    /// battery cost), only while the app already holds the permission, checked on every call (a revoked permission
    /// stops the header at once). The approximate location the user may grant is enough.
    public static func system(operations: Set<String>? = nil, maxAge: TimeInterval = defaultMaxAge) -> SentomaruLocationSharing {
        SentomaruLocationSharing(operations: operations) { SystemLocation.lastKnown(maxAge: maxAge) }
    }
    #endif

    /// The header value for `operation`, or nil (the header is then left out). Never throws.
    func headerValue(for operation: String) -> String? {
        if let operations, !operations.contains(operation) { return nil }
        guard let fix = source() else { return nil }
        return SentomaruLocationHeader.encode(fix)
    }
}

/// The `x-sentomaru-location` header value: `{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}`, at most 128 bytes.
enum SentomaruLocationHeader {
    static let name = "x-sentomaru-location"
    static let maxBytes = 128
    private static let maxAccuracyMeters = 100_000.0

    /// Nil when the fix is outside the contract's ranges or the value would not fit: the header is then left out.
    static func encode(_ fix: SentomaruLocationFix) -> String? {
        let lat = fix.latitude, lon = fix.longitude
        guard lat.isFinite, lon.isFinite, (-90.0...90.0).contains(lat), (-180.0...180.0).contains(lon) else { return nil }
        var accuracy: Int?
        if let meters = fix.accuracyMeters {
            guard meters.isFinite, meters >= 0, meters <= maxAccuracyMeters else { return nil }
            accuracy = Int(meters.rounded(.up))
        }
        var json = "{\"latitude\":\(degrees(lat)),\"longitude\":\(degrees(lon))"
        if let accuracy { json += ",\"accuracyMeters\":\(accuracy)" }
        json += "}"
        return json.utf8.count <= maxBytes ? json : nil
    }

    /// Five decimals (about 1 m), plain notation, "." separator in every locale.
    private static func degrees(_ value: Double) -> String {
        var text = String(format: "%.5f", locale: nil, value)
        while text.hasSuffix("0") { text.removeLast() }
        if text.hasSuffix(".") { text.removeLast() }
        return text == "-0" ? "0" : text
    }
}

#if canImport(CoreLocation)
private enum SystemLocation {
    static func lastKnown(maxAge: TimeInterval, now: Date = Date()) -> SentomaruLocationFix? {
        let manager = CLLocationManager()
        switch manager.authorizationStatus {
        case .authorizedAlways, .authorizedWhenInUse: break
        default: return nil
        }
        guard let location = manager.location, now.timeIntervalSince(location.timestamp) <= maxAge,
              location.horizontalAccuracy >= 0 else { return nil }
        return SentomaruLocationFix(latitude: location.coordinate.latitude, longitude: location.coordinate.longitude,
                                    accuracyMeters: location.horizontalAccuracy)
    }
}
#endif
