import CryptoKit
import Foundation
import XCTest
@testable import Sentomaru

/// G15 (w202): `SentomaruBundleIntegrity`, logic only. The code-signature parser reads synthetic Mach-O files (thin and fat)
/// and, when the host has it, the real signature of a macOS system app; the rest uses synthetic `Info.plist` and profiles.
/// No iPhone ran it: the live `check()` answers `UNKNOWN` `not_ios_device` here.
final class BundleIntegrityTests: XCTestCase {
    private static let bundleId = "br.com.exemplo.app"
    private static let team = "ABCDE12345"

    private static func infoPlist(_ id: String = bundleId) -> Data {
        try! PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": id, "CFBundleVersion": "7"],
                                            format: .xml, options: 0)
    }

    private static func profile(teams: [String] = [team], appId: String? = "\(team).\(bundleId)") -> Data {
        var plist: [String: Any] = ["TeamIdentifier": teams]
        if let appId { plist["Entitlements"] = ["application-identifier": appId] }
        let xml = try! PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        // A CMS envelope around the plist, as in embedded.mobileprovision: only the plist is read.
        return Data([0x30, 0x82, 0x01, 0x00]) + xml + Data([0x00, 0xA0, 0x82])
    }

    // MARK: synthetic Mach-O

    private static func be(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8(v >> 16 & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)] }
    private static func le(_ v: UInt32) -> [UInt8] { be(v).reversed() }

    /// A CodeDirectory with one special slot (`Info.plist`) and one code slot.
    private static func codeDirectory(identifier: String, team: String?, infoHash: Data?, hashType: UInt8 = 2,
                                      version: UInt32 = 0x20400) -> [UInt8] {
        let hashSize: Int = hashType == 1 || hashType == 3 ? 20 : (hashType == 4 ? 48 : 32)
        let fixed = 88
        let ident: [UInt8] = Array(identifier.utf8) + [0]
        let teamBytes: [UInt8] = team.map { Array($0.utf8) + [0] } ?? []
        let identOffset = fixed
        let teamOffset = team == nil ? 0 : identOffset + ident.count
        let special: [UInt8] = infoHash.map { [UInt8]($0) } ?? [UInt8](repeating: 0, count: hashSize)
        let hashOffset = identOffset + ident.count + teamBytes.count + hashSize
        let length = hashOffset + hashSize
        let fields: [UInt32] = [0xFADE_0C02, UInt32(length), version, 0, UInt32(hashOffset), UInt32(identOffset), 1, 1, 4096]
        var cd: [UInt8] = []
        for field in fields { cd.append(contentsOf: be(field)) }
        cd.append(contentsOf: [UInt8(hashSize), hashType, 0, 12])
        cd.append(contentsOf: be(0))
        cd.append(contentsOf: be(0))
        cd.append(contentsOf: be(UInt32(teamOffset)))
        cd.append(contentsOf: [UInt8](repeating: 0, count: fixed - cd.count))
        cd.append(contentsOf: ident)
        cd.append(contentsOf: teamBytes)
        cd.append(contentsOf: special)
        cd.append(contentsOf: [UInt8](repeating: 0xAB, count: hashSize))
        return cd
    }

    private static func superBlob(_ directories: [(UInt32, [UInt8])]) -> [UInt8] {
        var offset = 12 + directories.count * 8
        var index: [UInt8] = []
        var body: [UInt8] = []
        for (type, cd) in directories {
            index.append(contentsOf: be(type))
            index.append(contentsOf: be(UInt32(offset)))
            body += cd
            offset += cd.count
        }
        var out: [UInt8] = []
        for field: UInt32 in [0xFADE_0CC0, UInt32(offset), UInt32(directories.count)] { out.append(contentsOf: be(field)) }
        return out + index + body
    }

    private static func thinMachO(signature: [UInt8]?, cpu: UInt32 = CodeSignatureReader.cpuArm64) -> [UInt8] {
        let commandSize = signature == nil ? 0 : 16
        let dataOffset = 32 + commandSize + 16
        let header: [UInt32] = [0xFEED_FACF, cpu, 0, 2, signature == nil ? 0 : 1, UInt32(commandSize), 0, 0]
        var out: [UInt8] = []
        for field in header { out.append(contentsOf: le(field)) }
        if let signature {
            for field: UInt32 in [0x1D, 16, UInt32(dataOffset), UInt32(signature.count)] { out.append(contentsOf: le(field)) }
            out.append(contentsOf: [UInt8](repeating: 0, count: 16))
            out.append(contentsOf: signature)
        }
        return out
    }

    private static func signed(identifier: String = bundleId, team: String? = team, info: Data? = infoPlist()) -> CodeSignatureFacts {
        let cd = codeDirectory(identifier: identifier, team: team, infoHash: info.map { Data(SHA256.hash(data: $0)) })
        return CodeSignatureReader.parse(Data(thinMachO(signature: superBlob([(0, cd)]))))!
    }

    private func evaluate(_ signature: CodeSignatureFacts?, info: Data? = infoPlist(), profile: Data?? = .none,
                          expected: SentomaruBundleIntegrity.Expected = .init()) -> SentomaruBundleIntegrity.Report {
        SentomaruBundleIntegrity.evaluate(signature: signature, infoPlist: info, profile: profile, expected: expected)
    }

    // MARK: parser

    func testParsesIdentifierTeamAndTheInfoPlistSlotOfAThinBinary() throws {
        let facts = Self.signed()
        XCTAssertEqual(facts.identifier, Self.bundleId)
        XCTAssertEqual(facts.teamId, Self.team)
        XCTAssertEqual(facts.hashType, 2)
        XCTAssertEqual(facts.infoPlistHash, Data(SHA256.hash(data: Self.infoPlist())))
    }

    func testPrefersTheSha256DirectoryOverTheSha1One() throws {
        let info = Self.infoPlist()
        let sha1 = Self.codeDirectory(identifier: "sha1.id", team: Self.team, infoHash: Data(Insecure.SHA1.hash(data: info)), hashType: 1)
        let sha256 = Self.codeDirectory(identifier: Self.bundleId, team: Self.team, infoHash: Data(SHA256.hash(data: info)))
        let facts = try XCTUnwrap(CodeSignatureReader.parse(Data(Self.thinMachO(signature: Self.superBlob([(0, sha1), (0x1000, sha256)])))))
        XCTAssertEqual(facts.hashType, 2)
        XCTAssertEqual(facts.identifier, Self.bundleId)
        let onlySha1 = try XCTUnwrap(CodeSignatureReader.parse(Data(Self.thinMachO(signature: Self.superBlob([(0, sha1)])))))
        XCTAssertEqual(onlySha1.hash(info), onlySha1.infoPlistHash)
    }

    func testPicksTheHostSliceOfAFatBinary() throws {
        let info = Self.infoPlist()
        let other = Self.thinMachO(signature: Self.superBlob([(0, Self.codeDirectory(identifier: "outro", team: nil, infoHash: nil))]),
                                   cpu: CodeSignatureReader.cpuX86_64)
        let mine = Self.thinMachO(signature: Self.superBlob([(0, Self.codeDirectory(identifier: Self.bundleId, team: Self.team,
                                                                                     infoHash: Data(SHA256.hash(data: info))))]))
        let firstOffset = 4096
        let secondOffset = firstOffset + 4096
        let table: [UInt32] = [0xCAFE_BABE, 2,
                               CodeSignatureReader.cpuX86_64, 3, UInt32(firstOffset), UInt32(other.count), 12,
                               CodeSignatureReader.cpuArm64, 0, UInt32(secondOffset), UInt32(mine.count), 12]
        var fat: [UInt8] = []
        for field in table { fat.append(contentsOf: Self.be(field)) }
        fat += [UInt8](repeating: 0, count: firstOffset - fat.count) + other
        fat += [UInt8](repeating: 0, count: secondOffset - fat.count) + mine
        let data = Data(fat)
        let read: (Int, Int) -> Data? = { o, c in o + c <= data.count ? data.subdata(in: o..<o + c) : nil }
        XCTAssertEqual(CodeSignatureReader.parse(read: read, cpu: CodeSignatureReader.cpuArm64)?.identifier, Self.bundleId)
        XCTAssertEqual(CodeSignatureReader.parse(read: read, cpu: CodeSignatureReader.cpuX86_64)?.identifier, "outro")
    }

    func testUnsignedTruncatedOrForeignFilesAreUnreadable() {
        XCTAssertNil(CodeSignatureReader.parse(Data(Self.thinMachO(signature: nil))))
        let full = Self.thinMachO(signature: Self.superBlob([(0, Self.codeDirectory(identifier: "x", team: nil, infoHash: nil))]))
        XCTAssertNil(CodeSignatureReader.parse(Data(full.prefix(full.count - 10))))
        XCTAssertNil(CodeSignatureReader.parse(Data("not a mach-o".utf8)))
        var badMagic = full
        badMagic[64] ^= 0xFF
        XCTAssertNil(CodeSignatureReader.parse(Data(badMagic)))
    }

    /// A real signature, when the host has it: a macOS system app binds its `Info.plist`, has an identifier and no team id.
    func testReadsTheRealSignatureOfASystemApp() throws {
        let app = URL(fileURLWithPath: "/System/Applications/Calculator.app/Contents")
        guard FileManager.default.fileExists(atPath: app.appendingPathComponent("MacOS/Calculator").path) else {
            throw XCTSkip("no Calculator.app on this host")
        }
        let facts = try XCTUnwrap(CodeSignatureReader.read(app.appendingPathComponent("MacOS/Calculator")))
        let info = try Data(contentsOf: app.appendingPathComponent("Info.plist"))
        XCTAssertEqual(facts.identifier, SentomaruBundleIntegrity.bundleIdentifier(info))
        XCTAssertEqual(facts.hash(info), facts.infoPlistHash)
        let report = evaluate(facts, info: info)
        XCTAssertEqual(report.indicators, ["team_id_missing"])
        XCTAssertEqual(report.state, .detected)
    }

    // MARK: evaluation

    func testAConsistentSignatureWithoutProfileIsNotDetected() {
        let report = evaluate(Self.signed(), expected: .init(bundleId: Self.bundleId, teamId: Self.team))
        XCTAssertEqual(report, .init(state: .notDetected, indicators: [], partial: []))
    }

    func testAnInfoPlistEditedAfterSigningIsSeen() {
        let report = evaluate(Self.signed(), info: Self.infoPlist("br.com.outro.app"))
        XCTAssertEqual(report.indicators, ["info_plist_mismatch", "bundle_id_mismatch"])
        XCTAssertEqual(report.state, .detected)
    }

    func testAnUnboundInfoPlistIsSeen() {
        XCTAssertEqual(evaluate(Self.signed(info: nil)).indicators, ["info_plist_unbound"])
    }

    func testBundleIdAgainstTheSignatureAndTheExpectedValue() {
        XCTAssertEqual(evaluate(Self.signed(identifier: "br.com.outro")).indicators, ["bundle_id_mismatch"])
        XCTAssertEqual(evaluate(Self.signed(), expected: .init(bundleId: "br.com.esperado")).indicators, ["bundle_id_mismatch"])
    }

    func testTeamIdMissingAndAgainstTheExpectedValue() {
        XCTAssertEqual(evaluate(Self.signed(team: nil)).indicators, ["team_id_missing"])
        XCTAssertEqual(evaluate(Self.signed(team: nil), expected: .init(teamId: Self.team)).indicators,
                       ["team_id_missing", "team_id_mismatch"])
        // A re-signer with its own team and a coherent bundle passes every internal check; only the expected team sees it.
        let resigned = Self.signed(team: "ZZZZZ99999")
        XCTAssertEqual(evaluate(resigned, profile: .some(Self.profile(teams: ["ZZZZZ99999"], appId: "ZZZZZ99999.*"))).state,
                       .notDetected)
        XCTAssertEqual(evaluate(resigned, expected: .init(teamId: Self.team)).indicators, ["team_id_mismatch"])
    }

    func testProfileTeamAndAppId() {
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Self.profile())).state, .notDetected)
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Self.profile(appId: "\(Self.team).br.com.*"))).state, .notDetected)
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Self.profile(teams: ["OUTRO00000"]))).indicators, ["profile_team_mismatch"])
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Self.profile(appId: "\(Self.team).br.com.outro"))).indicators,
                       ["profile_app_id_mismatch"])
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Self.profile(appId: nil))).indicators, ["profile_app_id_mismatch"])
        // A legacy App ID prefix that differs from the team id is not compared.
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Self.profile(appId: "LEGACY0001.\(Self.bundleId)"))).state, .notDetected)
    }

    func testUnreadableSourcesArePartial() {
        XCTAssertEqual(evaluate(nil), .init(state: .unknown, indicators: [], partial: ["signature"]))
        XCTAssertEqual(evaluate(Self.signed(), info: nil), .init(state: .unknown, indicators: [], partial: ["info_plist"]))
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(nil)), .init(state: .unknown, indicators: [], partial: ["profile"]))
        XCTAssertEqual(evaluate(Self.signed(), profile: .some(Data("lixo".utf8))).partial, ["profile"])
        // An indicator wins over a partial read.
        XCTAssertEqual(evaluate(Self.signed(team: nil), info: nil).state, .detected)
    }

    func testOffAnIphoneTheLiveCheckReadsNothing() {
        for runtime in [SignalsEnvironment.Runtime.simulator, .other] {
            XCTAssertEqual(SentomaruBundleIntegrity.check(expected: .init(), runtime: runtime, bundle: .main),
                           .init(state: .unknown, indicators: [], partial: ["not_ios_device"]))
        }
        XCTAssertEqual(SentomaruBundleIntegrity.check(), .init(state: .unknown, indicators: [], partial: ["not_ios_device"]))
    }

    func testTheIndicatorOrderIsTheDocumentedVocabulary() {
        XCTAssertEqual(SentomaruBundleIntegrity.indicatorOrder.count, Set(SentomaruBundleIntegrity.indicatorOrder).count)
        XCTAssertEqual(SentomaruBundleIntegrity.indicatorOrder, [
            "info_plist_unbound", "info_plist_mismatch", "bundle_id_mismatch", "team_id_missing", "team_id_mismatch",
            "profile_team_mismatch", "profile_app_id_mismatch",
        ])
    }
}
