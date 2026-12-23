import Foundation

/// The `device-signals` list of a protected app, read by the app (N1 of the iOS post-build design): one `Info.plist` key
/// (`SentomaruDeviceSignals`, an array of strings) names which of the SDK's optional iOS signals the app collects, and
/// `fromInfoDictionary` turns it into the selection the app asks for a snapshot (`selection.snapshot()`).
///
/// Opt-in on both sides and nothing automatic: an app without the key, an empty list, an entry that is not a known id,
/// a repeated id, a value that is not an array of strings and any read failure all answer `nil` (no selection, no
/// signal). The SDK does not collect or send anything by itself because of this key. Nothing here writes the key: the
/// iOS post-build CLI does not edit `Info.plist` yet, so today only the app author puts it there. The signals stay
/// advisory and `client_observed`: they can be forged or evaded, and the server treats them as such.
public enum SentomaruDeviceSignals {
    /// The `Info.plist` key.
    public static let infoKey = "SentomaruDeviceSignals"

    /// The optional signals the key may name, in catalog order. A test keeps them inside the SDK's own capability lists.
    public static let ids = ["native_instrumentation", "binary_integrity", "jailbreak_artifacts", "dyld_injection"]

    /// The ids the value names, in catalog order; empty unless it is a non-empty array of known, distinct strings.
    public static func parse(_ value: Any?) -> [String] {
        guard let entries = value as? [Any], !entries.isEmpty, entries.count <= ids.count else { return [] }
        var names: [String] = []
        for entry in entries {
            guard let name = entry as? String, ids.contains(name), !names.contains(name) else { return [] }
            names.append(name)
        }
        return ids.filter { names.contains($0) }
    }

    /// What the app asked for: the named ids, and a snapshot limited to the six default signals plus those ids.
    public struct Selection: Sendable, Equatable {
        public let ids: [String]

        /// A snapshot with the default signals and only the named optional ones. `bundleIntegrity` (w220-21, study policy v2) adds
        /// `bundle_integrity` when the app passes the bundle id and team id it was built with: those values are compiled into the
        /// app, so no `Info.plist` list can carry them, and without them the signal is not collected (nothing is guessed).
        public func snapshot(collector: SignalsCollector = SignalsCollector(),
                             bundleIntegrity: SentomaruBundleIntegrity.Expected? = nil) -> SignalsSnapshot {
            let full = collector.snapshot(instrumentation: ids.contains("native_instrumentation"),
                                          binaryIntegrity: ids.contains("binary_integrity"),
                                          iosRasp: ids.contains("jailbreak_artifacts") || ids.contains("dyld_injection"),
                                          bundleIntegrity: bundleIntegrity)
            let optional = Set(SentomaruDeviceSignals.ids)
            let observations = full.observations.filter {
                $0.capabilityId == "bundle_integrity" || !optional.contains($0.capabilityId) || ids.contains($0.capabilityId)
            }
            return SignalsSnapshot(catalogVersion: full.catalogVersion, collectedAt: full.collectedAt,
                                   durationMs: full.durationMs, observations: observations)
        }
    }

    /// The selection of a dictionary shaped like `Bundle.infoDictionary`; nil when the key is absent or invalid.
    public static func fromInfoDictionary(_ info: [String: Any]?) -> Selection? {
        let named = parse(info?[infoKey])
        return named.isEmpty ? nil : Selection(ids: named)
    }

    /// The selection of the app's own bundle. Never throws.
    public static func fromBundle(_ bundle: Bundle = .main) -> Selection? {
        fromInfoDictionary(bundle.infoDictionary)
    }
}
