import CryptoKit
import Foundation

/// G15 (w202): a local, consultive signal of bundle integrity for an iOS app, read from the app's own code signature, its
/// `Info.plist` and, when one is embedded, its provisioning profile. Public APIs and file reads only: no private API, no
/// network, nothing sent to the server. It is NOT a catalog capability (`contracts/sdk/signals-catalog-v1.json` is unchanged)
/// and does not enter `SignalsSnapshot`: the app calls it and decides what to do with the answer. Wiring it into the catalog
/// (new indicators of `binary_integrity` or a new id) changes the catalog version and is a separate decision.
///
/// | indicator | source | counts when |
/// |---|---|---|
/// | `info_plist_unbound` | CodeDirectory of the main executable | the signature has no `Info.plist` slot, or it is all zeros |
/// | `info_plist_mismatch` | `Info.plist` on disk and the CodeDirectory | the hash of the file differs from the bound one |
/// | `bundle_id_mismatch` | CodeDirectory identifier, `CFBundleIdentifier`, expected value | they disagree (the expected value only when the app gives one) |
/// | `team_id_missing` | CodeDirectory | the signature carries no team id (ad hoc or a re-signing tool without a team) |
/// | `team_id_mismatch` | CodeDirectory and expected value | the app gave an expected team id and the signature's differs |
/// | `profile_team_mismatch` | `embedded.mobileprovision` | a profile is embedded and the signature's team id is not among its `TeamIdentifier` |
/// | `profile_app_id_mismatch` | `embedded.mobileprovision` | a profile is embedded and its `application-identifier` does not cover the bundle id (the App ID prefix is not compared) |
///
/// `DETECTED` when any indicator appears; `UNKNOWN` when none appeared and a source could not be read (`partial`), or off an
/// iPhone or iPad (`partial` `not_ios_device`); `NOT_DETECTED` only when every source was read. Fixed codes only: no path,
/// hash, team id or profile content leaves this type.
///
/// Limits (not proven on a device): a re-signer with its own team passes every internal-consistency check (it re-binds the
/// `Info.plist` and writes a coherent profile); only `team_id_mismatch`, with an expected team id compiled into the app, sees
/// that case, and a repackager can patch that value or hook these readers. The profile's CMS signature is not verified (only
/// its plist is read). Evadable and advisory: never a deny reason on its own.
public enum SentomaruBundleIntegrity {
    /// Indicator codes, in report order.
    public static let indicatorOrder = [
        "info_plist_unbound", "info_plist_mismatch", "bundle_id_mismatch", "team_id_missing", "team_id_mismatch",
        "profile_team_mismatch", "profile_app_id_mismatch",
    ]

    /// Values the app knows at build time (compiled into its code, not read from the bundle). Each check runs only when the
    /// value is given.
    public struct Expected: Sendable, Equatable {
        public let bundleId: String?
        public let teamId: String?

        public init(bundleId: String? = nil, teamId: String? = nil) {
            self.bundleId = bundleId
            self.teamId = teamId
        }
    }

    public struct Report: Sendable, Equatable {
        public let state: SignalState
        /// Indicator codes found, in `indicatorOrder`.
        public let indicators: [String]
        /// Sources that could not be read: `signature`, `info_plist`, `profile`, or `not_ios_device`.
        public let partial: [String]
    }

    /// The running app's bundle. Off an iPhone or iPad (simulator, Mac, `swift test`) it answers `UNKNOWN`
    /// `not_ios_device` without reading anything: simulator builds are signed ad hoc, so every check would mislead there.
    public static func check(expected: Expected = Expected(), bundle: Bundle = .main) -> Report {
        check(expected: expected, runtime: SignalsEnvironment.liveRuntime, bundle: bundle)
    }

    static func check(expected: Expected, runtime: SignalsEnvironment.Runtime, bundle: Bundle) -> Report {
        guard runtime == .device else { return Report(state: .unknown, indicators: [], partial: ["not_ios_device"]) }
        let root = bundle.bundleURL
        let profileURL = root.appendingPathComponent("embedded.mobileprovision")
        let profile: Data?? = FileManager.default.fileExists(atPath: profileURL.path)
            ? .some(try? Data(contentsOf: profileURL)) : .none
        return evaluate(signature: bundle.executableURL.flatMap(CodeSignatureReader.read),
                        infoPlist: try? Data(contentsOf: root.appendingPathComponent("Info.plist")),
                        profile: profile, expected: expected)
    }

    /// Pure over the three sources. `profile`: `.none` = no profile embedded; `.some(nil)` = embedded but unreadable.
    static func evaluate(signature: CodeSignatureFacts?, infoPlist: Data?, profile: Data??, expected: Expected) -> Report {
        var found = Set<String>()
        var partial: [String] = []
        let infoBundleId = infoPlist.flatMap(Self.bundleIdentifier)
        if signature == nil { partial.append("signature") }
        if infoBundleId == nil { partial.append("info_plist") }

        if let signature {
            if let bound = signature.infoPlistHash {
                if let infoPlist, signature.hash(infoPlist) != bound { found.insert("info_plist_mismatch") }
            } else {
                found.insert("info_plist_unbound")
            }
            if let infoBundleId, signature.identifier != infoBundleId { found.insert("bundle_id_mismatch") }
            if let want = expected.bundleId, signature.identifier != want { found.insert("bundle_id_mismatch") }
            if let team = signature.teamId {
                if let want = expected.teamId, team != want { found.insert("team_id_mismatch") }
            } else {
                found.insert("team_id_missing")
                if expected.teamId != nil { found.insert("team_id_mismatch") }
            }
        }
        if let want = expected.bundleId, let infoBundleId, infoBundleId != want { found.insert("bundle_id_mismatch") }

        if case .some(let data) = profile {
            if let facts = data.flatMap(ProvisioningProfileFacts.parse) {
                if let team = signature?.teamId, !facts.teamIds.contains(team) { found.insert("profile_team_mismatch") }
                if let bundleId = infoBundleId ?? signature?.identifier, !facts.covers(bundleId: bundleId) {
                    found.insert("profile_app_id_mismatch")
                }
            } else {
                partial.append("profile")
            }
        }
        let indicators = indicatorOrder.filter(found.contains)
        let state: SignalState = !indicators.isEmpty ? .detected : (partial.isEmpty ? .notDetected : .unknown)
        return Report(state: state, indicators: indicators, partial: partial)
    }

    static func bundleIdentifier(_ infoPlist: Data) -> String? {
        guard let object = try? PropertyListSerialization.propertyList(from: infoPlist, format: nil),
              let id = (object as? [String: Any])?["CFBundleIdentifier"] as? String, !id.isEmpty else { return nil }
        return id
    }
}

/// What the best CodeDirectory of the main executable says.
struct CodeSignatureFacts: Sendable, Equatable {
    /// CodeDirectory `hashType`: 1 SHA-1, 2 SHA-256, 3 SHA-256 truncated to 20 bytes, 4 SHA-384.
    let hashType: UInt8
    let identifier: String
    let teamId: String?
    /// Special slot -1 (`Info.plist`); nil when the directory has no such slot or it is all zeros.
    let infoPlistHash: Data?
    /// `get-task-allow` boolean from `CSSLOT_ENTITLEMENTS` (magic 0xFADE7171); nil when no entitlements blob was read.
    let getTaskAllow: Bool?

    init(hashType: UInt8, identifier: String, teamId: String?, infoPlistHash: Data?, getTaskAllow: Bool? = nil) {
        self.hashType = hashType
        self.identifier = identifier
        self.teamId = teamId
        self.infoPlistHash = infoPlistHash
        self.getTaskAllow = getTaskAllow
    }

    func hash(_ data: Data) -> Data {
        switch hashType {
        case 1: return Data(Insecure.SHA1.hash(data: data))
        case 3: return Data(Data(SHA256.hash(data: data)).prefix(20))
        case 4: return Data(SHA384.hash(data: data))
        default: return Data(SHA256.hash(data: data))
        }
    }
}

/// Reads the embedded code signature of a Mach-O file (thin 64-bit or fat): `LC_CODE_SIGNATURE` → SuperBlob →
/// CodeDirectory. Pure over bytes for tests; every read is bounds-checked.
enum CodeSignatureReader {
    private static let mhMagic64: UInt32 = 0xFEED_FACF
    private static let fatMagic: UInt32 = 0xCAFE_BABE
    private static let fatMagic64: UInt32 = 0xCAFE_BABF
    private static let lcCodeSignature: UInt32 = 0x1D
    private static let superBlobMagic: UInt32 = 0xFADE_0CC0
    private static let codeDirectoryMagic: UInt32 = 0xFADE_0C02
    private static let entitlementsMagic: UInt32 = 0xFADE_7171
    private static let entitlementsSlotType: UInt32 = 5
    private static let maxSignature = 8 << 20
    static let cpuArm64: UInt32 = 0x0100_000C
    static let cpuX86_64: UInt32 = 0x0100_0007

    static var hostCpu: UInt32 {
        #if arch(x86_64)
        return cpuX86_64
        #else
        return cpuArm64
        #endif
    }

    /// Reads only the header, the load commands and the signature blob, never the whole executable.
    @Sendable static func read(_ url: URL) -> CodeSignatureFacts? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        func chunk(_ offset: Int, _ count: Int) -> Data? {
            guard offset >= 0, count >= 0, (try? handle.seek(toOffset: UInt64(offset))) != nil,
                  let data = try? handle.read(upToCount: count), data.count == count else { return nil }
            return data
        }
        return parse(read: chunk)
    }

    static func parse(_ file: Data) -> CodeSignatureFacts? {
        parse { offset, count in
            guard offset >= 0, count >= 0, offset <= file.count, count <= file.count - offset else { return nil }
            return file.subdata(in: file.startIndex + offset ..< file.startIndex + offset + count)
        }
    }

    static func parse(read: (Int, Int) -> Data?, cpu: UInt32 = hostCpu) -> CodeSignatureFacts? {
        guard let head = read(0, 8) else { return nil }
        let magicBE = be32(head, 0)
        var slice = 0
        if magicBE == fatMagic || magicBE == fatMagic64 {
            let entry = magicBE == fatMagic ? 20 : 32
            let count = Int(be32(head, 4))
            guard count > 0, count <= 32, let table = read(8, count * entry) else { return nil }
            var chosen: Int?
            for i in 0..<count {
                let base = i * entry
                let offset = magicBE == fatMagic ? Int(be32(table, base + 8)) : Int(be64(table, base + 8))
                if be32(table, base) == cpu { chosen = offset; break }
                if chosen == nil { chosen = offset }
            }
            guard let chosen else { return nil }
            slice = chosen
        }
        guard let header = read(slice, 32), le32(header, 0) == mhMagic64 else { return nil }
        let ncmds = Int(le32(header, 16))
        let sizeOfCmds = Int(le32(header, 20))
        guard ncmds <= 1024, sizeOfCmds <= 1 << 20, let commands = read(slice + 32, sizeOfCmds) else { return nil }
        var offset = 0
        var location: (Int, Int)?
        for _ in 0..<ncmds {
            guard offset + 8 <= commands.count else { return nil }
            let cmd = le32(commands, offset)
            let size = Int(le32(commands, offset + 4))
            guard size >= 8, offset + size <= commands.count else { return nil }
            if cmd == lcCodeSignature {
                guard size >= 16 else { return nil }
                location = (Int(le32(commands, offset + 8)), Int(le32(commands, offset + 12)))
            }
            offset += size
        }
        guard let (dataOffset, dataSize) = location, dataSize >= 12, dataSize <= maxSignature,
              let blob = read(slice + dataOffset, dataSize) else { return nil }
        return superBlob(blob)
    }

    static func superBlob(_ blob: Data) -> CodeSignatureFacts? {
        guard blob.count >= 12, be32(blob, 0) == superBlobMagic else { return nil }
        let count = Int(be32(blob, 8))
        guard count <= 64, 12 + count * 8 <= blob.count else { return nil }
        var best: CodeSignatureFacts?
        var getTaskAllow: Bool?
        for i in 0..<count {
            let type = be32(blob, 12 + i * 8)
            let offset = Int(be32(blob, 16 + i * 8))
            if type == entitlementsSlotType {
                if let parsed = parseEntitlementsGetTaskAllow(blob, at: offset) { getTaskAllow = parsed }
                continue
            }
            guard type == 0 || (0x1000...0x1004).contains(type) else { continue }
            guard let facts = codeDirectory(blob, at: offset) else { return nil }
            if best == nil || rank(facts.hashType) > rank(best!.hashType) { best = facts }
        }
        guard let best else { return nil }
        return CodeSignatureFacts(hashType: best.hashType, identifier: best.identifier, teamId: best.teamId,
                                  infoPlistHash: best.infoPlistHash, getTaskAllow: getTaskAllow)
    }

    private static func parseEntitlementsGetTaskAllow(_ blob: Data, at start: Int) -> Bool? {
        guard start >= 0, start + 8 <= blob.count, be32(blob, start) == entitlementsMagic else { return nil }
        let length = Int(be32(blob, start + 4))
        guard length > 8, length <= 256 * 1024, start + length <= blob.count else { return nil }
        let xml = blob.subdata(in: blob.startIndex + start + 8 ..< blob.startIndex + start + length)
        guard let obj = try? PropertyListSerialization.propertyList(from: xml, format: nil),
              let dict = obj as? [String: Any] else { return nil }
        return (dict["get-task-allow"] as? Bool) ?? false
    }

    /// SHA-256 first, then SHA-384, then the truncated SHA-256, then SHA-1.
    private static func rank(_ hashType: UInt8) -> Int {
        switch hashType {
        case 2: return 4
        case 4: return 3
        case 3: return 2
        case 1: return 1
        default: return 0
        }
    }

    private static func codeDirectory(_ blob: Data, at start: Int) -> CodeSignatureFacts? {
        guard start >= 0, start + 44 <= blob.count, be32(blob, start) == codeDirectoryMagic else { return nil }
        let length = Int(be32(blob, start + 4))
        guard length >= 44, start + length <= blob.count else { return nil }
        let cd = blob.subdata(in: blob.startIndex + start ..< blob.startIndex + start + length)
        let version = be32(cd, 8)
        let hashOffset = Int(be32(cd, 16))
        let identOffset = Int(be32(cd, 20))
        let nSpecial = Int(be32(cd, 24))
        let hashSize = Int(cd[cd.startIndex + 36])
        let hashType = cd[cd.startIndex + 37]
        guard [1, 2, 3, 4].contains(hashType), hashSize > 0, hashSize <= 64,
              let identifier = cString(cd, identOffset), !identifier.isEmpty else { return nil }
        var team: String?
        if version >= 0x20200, cd.count >= 52 {
            let teamOffset = Int(be32(cd, 48))
            if teamOffset != 0 { team = cString(cd, teamOffset).flatMap { $0.isEmpty ? nil : $0 } }
        }
        var info: Data?
        if nSpecial >= 1, hashOffset - hashSize >= 0, hashOffset <= cd.count {
            let slot = cd.subdata(in: cd.startIndex + hashOffset - hashSize ..< cd.startIndex + hashOffset)
            if slot.contains(where: { $0 != 0 }) { info = slot }
        }
        return CodeSignatureFacts(hashType: hashType, identifier: identifier, teamId: team, infoPlistHash: info)
    }

    private static func cString(_ data: Data, _ offset: Int) -> String? {
        guard offset > 0, offset < data.count else { return nil }
        let bytes = data[(data.startIndex + offset)...]
        guard let end = bytes.firstIndex(of: 0) else { return nil }
        return String(data: data[(data.startIndex + offset)..<end], encoding: .utf8)
    }

    static func be32(_ d: Data, _ o: Int) -> UInt32 {
        let b = d.startIndex + o
        return UInt32(d[b]) << 24 | UInt32(d[b + 1]) << 16 | UInt32(d[b + 2]) << 8 | UInt32(d[b + 3])
    }

    private static func be64(_ d: Data, _ o: Int) -> UInt64 { UInt64(be32(d, o)) << 32 | UInt64(be32(d, o + 4)) }

    static func le32(_ d: Data, _ o: Int) -> UInt32 {
        let b = d.startIndex + o
        return UInt32(d[b]) | UInt32(d[b + 1]) << 8 | UInt32(d[b + 2]) << 16 | UInt32(d[b + 3]) << 24
    }
}

/// The plist inside `embedded.mobileprovision` (a CMS envelope whose signature is not checked here).
struct ProvisioningProfileFacts: Sendable, Equatable {
    let teamIds: [String]
    let applicationIdentifier: String?
    let provisionsAllDevices: Bool
    let hasProvisionedDevices: Bool

    init(teamIds: [String], applicationIdentifier: String?, provisionsAllDevices: Bool = false, hasProvisionedDevices: Bool = false) {
        self.teamIds = teamIds
        self.applicationIdentifier = applicationIdentifier
        self.provisionsAllDevices = provisionsAllDevices
        self.hasProvisionedDevices = hasProvisionedDevices
    }

    static func parse(_ data: Data) -> ProvisioningProfileFacts? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
              let object = try? PropertyListSerialization.propertyList(from: data[start.lowerBound..<end.upperBound], format: nil),
              let plist = object as? [String: Any], let teams = plist["TeamIdentifier"] as? [String], !teams.isEmpty else {
            return nil
        }
        let entitlements = plist["Entitlements"] as? [String: Any]
        let allDevices = (plist["ProvisionsAllDevices"] as? Bool) == true
        let hasDevices = (plist["ProvisionedDevices"] as? [Any])?.isEmpty == false
        return ProvisioningProfileFacts(teamIds: teams,
                                        applicationIdentifier: entitlements?["application-identifier"] as? String,
                                        provisionsAllDevices: allDevices,
                                        hasProvisionedDevices: hasDevices)
    }

    /// Whether the profile's App ID covers `bundleId`: the part after the App ID prefix is the bundle id, or a wildcard
    /// ending in `*` that prefixes it. The prefix itself is not compared: a legacy App ID prefix may differ from the team id.
    /// Without an App ID the profile covers nothing.
    func covers(bundleId: String) -> Bool {
        guard let appId = applicationIdentifier, let dot = appId.firstIndex(of: ".") else { return false }
        let pattern = String(appId[appId.index(after: dot)...])
        if pattern.hasSuffix("*") { return bundleId.hasPrefix(String(pattern.dropLast())) }
        return pattern == bundleId
    }
}
