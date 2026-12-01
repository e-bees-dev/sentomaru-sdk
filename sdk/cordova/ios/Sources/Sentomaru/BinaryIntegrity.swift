import Foundation
#if canImport(MachO)
import MachO
#endif

/// D-12c iOS side (catalog 1.17.0, consultive, opt-in): signs that the installed binary is not the one the store signed
/// and encrypted, from public APIs only. iOS has no installer package and no per-file hash the app may read from the
/// store copy, so this never compares a digest (the Android `code_integrity` aggregate is not reproduced here).
///
/// | indicator | source | counts when |
/// |---|---|---|
/// | `signature_missing` | load commands of the main image, in memory | there is no `LC_CODE_SIGNATURE` |
/// | `resources_missing` | the app bundle | `_CodeSignature/CodeResources` is absent |
/// | `decrypted_binary` | `LC_ENCRYPTION_INFO(_64)` of the main image | `cryptid` is 0 and no provisioning profile is embedded (a store binary is FairPlay encrypted on a device; a development build is not, but carries a profile) |
/// | `profile_embedded` | the app bundle | `embedded.mobileprovision` exists (development, ad hoc or enterprise install; a store install has none) |
///
/// `DETECTED` when any indicator appears: every development build is `DETECTED` by `profile_embedded`, which is expected
/// and the reason the capability is opt-in and consultive. `UNKNOWN` (`detail.partial`) when none appeared and a source
/// could not be read; `NOT_DETECTED` only when all four ran and found nothing; `UNKNOWN` `partial=not_ios_device` off an
/// iPhone or iPad. `detail` carries fixed codes only, never a path, profile content, team id or hash. Declared by the app
/// and evadable: the SDK of a repackaged app, or a hook on these readers, reports a clean result.
extension SignalsCollector {
    static let binaryIntegrityIndicatorOrder = ["signature_missing", "resources_missing", "decrypted_binary", "profile_embedded"]

    func binaryIntegrity() -> SignalObservation {
        let at = now()
        guard environment.runtime == .device else {
            return SignalObservation("binary_integrity", .unknown, at: at,
                                     detail: ["indicators": "none", "partial": "not_ios_device"])
        }
        var found = Set<String>()
        var partial: [String] = []
        let image = environment.mainImage()
        let profile = environment.bundleHasFile("embedded.mobileprovision")
        if let image {
            if !image.hasCodeSignature { found.insert("signature_missing") }
        } else {
            partial.append("main_image")
        }
        if let resources = environment.bundleHasFile("_CodeSignature/CodeResources") {
            if !resources { found.insert("resources_missing") }
        } else {
            partial.append("code_resources")
        }
        if let profile {
            if profile { found.insert("profile_embedded") }
        } else {
            partial.append("profile")
        }
        // The encryption check needs both the image and the profile answer: with either missing it is not evaluated.
        if let image, let profile {
            if image.encryptionCryptId == 0 && !profile { found.insert("decrypted_binary") }
        } else {
            partial.append("encryption")
        }
        let indicators = Self.binaryIntegrityIndicatorOrder.filter(found.contains)
        var detail = ["indicators": indicators.isEmpty ? "none" : indicators.joined(separator: ",")]
        if !partial.isEmpty { detail["partial"] = partial.joined(separator: ",") }
        let state: SignalState = !indicators.isEmpty ? .detected : (partial.isEmpty ? .notDetected : .unknown)
        return SignalObservation("binary_integrity", state, at: at, detail: detail)
    }
}

/// What the load commands of the main image say (`MachOInspector`).
struct MainImageFacts: Sendable, Equatable {
    let hasCodeSignature: Bool
    /// `cryptid` of `LC_ENCRYPTION_INFO(_64)`; nil when the image has no such command (nothing to say about encryption).
    let encryptionCryptId: UInt32?
}

/// Reads the load commands of a 64-bit Mach-O header already mapped in memory (no file access). Pure over a byte buffer so
/// tests feed synthetic headers; every read is bounds-checked against `length`.
enum MachOInspector {
    private static let magic64: UInt32 = 0xFEED_FACF
    private static let lcCodeSignature: UInt32 = 0x1D
    private static let lcEncryptionInfo: UInt32 = 0x21
    private static let lcEncryptionInfo64: UInt32 = 0x2C
    private static let headerSize = 32
    private static let maxCommands: UInt32 = 1024

    /// nil when the buffer is not a little-endian 64-bit Mach-O header or a command overruns `length`.
    static func inspect(_ base: UnsafeRawPointer, length: Int) -> MainImageFacts? {
        guard length >= headerSize, base.loadUnaligned(as: UInt32.self) == magic64 else { return nil }
        let count = base.loadUnaligned(fromByteOffset: 16, as: UInt32.self)
        let sizeOfCommands = Int(base.loadUnaligned(fromByteOffset: 20, as: UInt32.self))
        guard count <= maxCommands, headerSize + sizeOfCommands <= length else { return nil }
        var offset = headerSize
        var signed = false
        var cryptId: UInt32?
        for _ in 0..<count {
            guard offset + 8 <= length else { return nil }
            let command = base.loadUnaligned(fromByteOffset: offset, as: UInt32.self)
            let size = Int(base.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self))
            guard size >= 8, offset + size <= length else { return nil }
            switch command {
            case lcCodeSignature: signed = true
            case lcEncryptionInfo, lcEncryptionInfo64:
                // encryption_info_command: cmd, cmdsize, cryptoff, cryptsize, cryptid
                guard size >= 20 else { return nil }
                cryptId = base.loadUnaligned(fromByteOffset: offset + 16, as: UInt32.self)
            default: break
            }
            offset += size
        }
        return MainImageFacts(hasCodeSignature: signed, encryptionCryptId: cryptId)
    }

    @Sendable static func liveMainImage() -> MainImageFacts? {
        #if canImport(MachO) && !targetEnvironment(simulator)
        guard _dyld_image_count() > 0, let header = _dyld_get_image_header(0) else { return nil }
        // The header plus every load command: size from the header itself, capped by the parser's own bounds.
        let sizeOfCommands = Int(UnsafeRawPointer(header).loadUnaligned(fromByteOffset: 20, as: UInt32.self))
        return inspect(UnsafeRawPointer(header), length: 32 + min(sizeOfCommands, 1 << 20))
        #else
        return nil
        #endif
    }

    /// Whether `relative` exists inside the app bundle; nil when the bundle path is unknown.
    @Sendable static func liveBundleHasFile(_ relative: String) -> Bool? {
        guard !Bundle.main.bundlePath.isEmpty else { return nil }
        return FileManager.default.fileExists(atPath: Bundle.main.bundlePath + "/" + relative)
    }
}
