import Foundation

/// #816 Fatia 3: iOS distribution channel classification (`installer_class`, consultive, declared, public APIs only).
///
/// Rules against false positives & false negatives:
/// - Fresh App Store / MDM installs may not have materialized `appStoreReceiptURL` on disk yet; absent `embedded.mobileprovision`
///   with a signed `teamId` still classifies as `app_store` (never sideload).
/// - TrollStore installs without `embedded.mobileprovision` but with an ad-hoc Mach-O signature (`teamId == nil`); crossing
///   those two catches TrollStore as `sideload_or_unknown`.
/// - Off an iPhone/iPad (simulator, macOS) always returns `UNKNOWN` (`partial=not_ios_device`).
public enum SentomaruInstallerClass {
    /// Pure classification for deterministic unit tests and live collection.
    static func classify(runtime: SignalsEnvironment.Runtime,
                         embeddedProfile: Data??,
                         signatureTeamId: String?,
                         receiptFilename: String?,
                         at observedAt: Date) -> SignalObservation {
        guard runtime == .device else {
            return SignalObservation("installer_class", .unknown, at: observedAt,
                                     detail: ["class": "unknown", "partial": "not_ios_device"])
        }
        if case .some(let data) = embeddedProfile {
            guard let facts = data.flatMap(ProvisioningProfileFacts.parse) else {
                return SignalObservation("installer_class", .unknown, at: observedAt,
                                         detail: ["class": "unknown", "partial": "profile"])
            }
            let cls: String
            if facts.provisionsAllDevices {
                cls = "enterprise"
            } else if facts.hasProvisionedDevices {
                cls = "adhoc_or_dev"
            } else {
                cls = "sideload_or_unknown"
            }
            return SignalObservation("installer_class", .detected, at: observedAt,
                                     detail: ["class": cls, "initiator": cls])
        }
        if signatureTeamId == nil {
            return SignalObservation("installer_class", .detected, at: observedAt,
                                     detail: ["class": "sideload_or_unknown", "initiator": "sideload_or_unknown"])
        }
        let cls = (receiptFilename == "sandboxReceipt") ? "testflight" : "app_store"
        return SignalObservation("installer_class", .detected, at: observedAt,
                                 detail: ["class": cls, "initiator": cls])
    }

    /// Reads the running bundle on an iOS device; off-device returns `UNKNOWN` without touching disk.
    public static func check(bundle: Bundle = .main, at observedAt: Date = Date()) -> SignalObservation {
        let runtime = SignalsEnvironment.liveRuntime
        guard runtime == .device else {
            return classify(runtime: runtime, embeddedProfile: .none, signatureTeamId: nil, receiptFilename: nil, at: observedAt)
        }
        let profileURL = bundle.bundleURL.appendingPathComponent("embedded.mobileprovision")
        let profile: Data?? = FileManager.default.fileExists(atPath: profileURL.path)
            ? .some(try? Data(contentsOf: profileURL)) : .none
        let teamId = bundle.executableURL.flatMap(CodeSignatureReader.read)?.teamId
        let receiptName = bundle.appStoreReceiptURL?.lastPathComponent
        return classify(runtime: runtime, embeddedProfile: profile, signatureTeamId: teamId,
                        receiptFilename: receiptName, at: observedAt)
    }
}
