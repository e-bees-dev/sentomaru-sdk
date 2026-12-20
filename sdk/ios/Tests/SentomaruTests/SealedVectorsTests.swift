import CryptoKit
import Foundation
import XCTest
@testable import Sentomaru

/// G11 (w202): the iOS SDK reader of the sealed format v1 (`SentomaruSealed.Reader`) against
/// contracts/devsecops/sealed-v1-vectors.json, the same positive and negative cases as the Kotlin reader, the Dart plugin, the
/// Python reference and the C# reader. The vectors' `probe` rules (sizes before any AEAD, inflate cap) are checked through
/// the reader's counters, as the other readers do. Logic only: no iOS producer exists and no iPhone ran it.
final class SealedVectorsTests: XCTestCase {
    private static let dir = "assets/sentomaru/sealed/"
    private static let kFmt = Data(SHA256.hash(data: Data("Sentomaru sealed assets format v1 public constant".utf8)))

    private typealias Reader = SentomaruSealed.Reader

    private static func hex(_ text: String) -> Data {
        var out = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    private static func hexString(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private static func nameOf(_ path: String) -> String {
        dir + hexString(Data(SHA256.hash(data: Data(path.utf8)))) + ".bin"
    }

    private func vectors() throws -> [String: Any] {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("contracts/devsecops/sealed-v1-vectors.json")
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private static func reader(_ entries: [String: Data], package: String, versionCode: Int, allowPlainFallback: Bool = false,
                               plainStringsPath: String? = nil) -> Reader {
        Reader(package: package, versionCode: Int64(versionCode), allowPlainFallback: allowPlainFallback,
               plainStringsPath: plainStringsPath, source: { name, limit in entries[name].map { Data($0.prefix(limit &+ 1)) } })
    }

    private func entries(of vector: [String: Any]) -> [String: Data] {
        let header = vector["header"] as! [String: Any]
        var out = [header["entry"] as! String: Self.hex(header["sealedHex"] as! String)]
        for file in vector["files"] as! [[String: Any]] { out[file["sealedEntry"] as! String] = Self.hex(file["sealedHex"] as! String) }
        return out
    }

    private func mutated(_ vector: [String: Any], _ spec: [String: Any]) -> [String: Data] {
        var out = entries(of: vector)
        guard let target = spec["target"] as? String else { return out }
        let name = target == "header" ? (vector["header"] as! [String: Any])["entry"] as! String : Self.nameOf(target)
        let op = spec["op"] as! [String: Any]
        var data = [UInt8](out[name]!)
        func index(_ raw: Int) -> Int { raw < 0 ? raw + data.count : raw }
        switch op["kind"] as! String {
        case "delete": out[name] = nil; return out
        case "move": out[Self.nameOf(op["to"] as! String)] = out.removeValue(forKey: name); return out
        case "xor": data[index(op["offset"] as! Int)] ^= UInt8(op["value"] as! Int)
        case "set":
            let patch = [UInt8](Self.hex(op["hex"] as! String))
            let at = index(op["offset"] as! Int)
            data.replaceSubrange(at..<min(at + patch.count, data.count), with: patch)
        case "truncate": data = Array(data.prefix(op["length"] as! Int))
        case "pad": data += [UInt8](repeating: 0, count: op["length"] as! Int)
        case "replace": data = [UInt8](Self.hex(op["hex"] as! String))
        default: XCTFail("unknown op")
        }
        out[name] = Data(data)
        return out
    }

    func testKFmtIsThePublishedConstantAndHkdfReproducesRfc5869() throws {
        let v = try vectors()
        XCTAssertEqual(Self.hexString(Self.kFmt), (v["kFmt"] as! [String: Any])["hex"] as? String)
        let cases = v["hkdfRfc5869"] as! [[String: Any]]
        XCTAssertEqual(cases.count, 3)
        for c in cases {
            let salt = Self.hex(c["saltHex"] as! String)
            let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: Self.hex(c["ikmHex"] as! String)),
                                             salt: salt, info: Self.hex(c["infoHex"] as! String), outputByteCount: c["length"] as! Int)
            XCTAssertEqual(key.withUnsafeBytes { Self.hexString(Data($0)) }, c["okmHex"] as? String)
        }
    }

    func testEveryPositiveCaseOpensToItsPlaintextAndItsStrings() throws {
        var files = 0
        for vector in try vectors()["cases"] as! [[String: Any]] {
            let reader = Self.reader(entries(of: vector), package: vector["package"] as! String, versionCode: vector["versionCode"] as! Int)
            for file in vector["files"] as! [[String: Any]] {
                files += 1
                XCTAssertEqual(Self.hexString(try reader.bytes(file["path"] as! String)), file["plainHex"] as? String)
            }
            for lookup in vector["lookups"] as! [[String: Any]] {
                XCTAssertEqual(try reader.string(lookup["key"] as! String), lookup["value"] as? String)
            }
            if (vector["header"] as! [String: Any])["stringsPath"] is NSNull {
                XCTAssertThrowsError(try reader.string("qualquer")) { XCTAssertEqual(($0 as? SentomaruSealed.Failure)?.code, "not-sealed") }
            }
        }
        XCTAssertGreaterThanOrEqual(files, 4)
    }

    func testEveryNegativeCaseFailsWithTheListedErrorByTheRuleItNames() throws {
        let v = try vectors()
        let cases = Dictionary(uniqueKeysWithValues: (v["cases"] as! [[String: Any]]).map { ($0["name"] as! String, $0) })
        let negatives = v["negative"] as! [[String: Any]]
        XCTAssertGreaterThanOrEqual(negatives.count, 31)
        for spec in negatives {
            let name = spec["name"] as! String
            let vector = cases[spec["case"] as! String]!
            let other = spec["as"] as? [String: Any]
            let reader = Self.reader(mutated(vector, spec), package: other?["package"] as? String ?? vector["package"] as! String,
                                versionCode: other?["versionCode"] as? Int ?? vector["versionCode"] as! Int)
            let probe = spec["probe"] as? String
            if probe != nil, spec["target"] as? String != "header" { _ = try reader.headerOrNil() }
            let before = reader.aeadRuns
            do {
                if let read = spec["read"] as? [String: Any] { _ = try reader.string(read["string"] as! String) }
                else { _ = try reader.bytes(spec["read"] as! String) }
                XCTFail("\(name): no error")
            } catch let error as SentomaruSealed.Failure {
                XCTAssertEqual(error.code, spec["error"] as? String, name)
            } catch { XCTFail("\(name): \(error)") }
            if probe == "before-aead" { XCTAssertEqual(reader.aeadRuns, before, "\(name): AEAD ran before the size check") }
            if probe == "inflate-cap" { XCTAssertEqual(reader.inflateCaps, [101], name) }
        }
    }

    func testTheSdkConstantIsThePublishedOne() throws {
        let v = try vectors()
        XCTAssertEqual(Self.hexString(SentomaruSealed.Format.kFmt), (v["kFmt"] as! [String: Any])["hex"] as? String)
        XCTAssertEqual(SentomaruSealed.Format.kFmt, Self.kFmt)
        let limits = try XCTUnwrap(v["readerLimits"] as? [String: Any])
        XCTAssertEqual(limits["headerBytes"] as? Int, SentomaruSealed.Format.maxHeader)
        XCTAssertEqual(limits["entryBytes"] as? Int, SentomaruSealed.Format.maxEntry)
        XCTAssertEqual(limits["declaredLength"] as? Int, SentomaruSealed.Format.maxFile)
    }

    func testFileSourceOpensASealedTreeOnDiskAndAnUnsealedOneIsNotSealed() throws {
        let vector = try XCTUnwrap((try vectors()["cases"] as! [[String: Any]]).first)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("sealed-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        for (name, data) in entries(of: vector) {
            let url = root.appendingPathComponent(name)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url)
        }
        let reader = Reader(package: vector["package"] as! String, versionCode: Int64(vector["versionCode"] as! Int), root: root)
        for file in vector["files"] as! [[String: Any]] {
            XCTAssertEqual(Self.hexString(try reader.bytes(file["path"] as! String)), file["plainHex"] as? String)
        }
        let empty = Reader(package: "p", versionCode: 1, root: root.appendingPathComponent("nothing"))
        XCTAssertThrowsError(try empty.bytes("assets/a.json")) { XCTAssertEqual($0 as? SentomaruSealed.Failure, .notSealed) }
    }

    func testPlainFallbackOnlyWithoutHeaderAndOnlyInADebugBuild() throws {
        let plain = ["assets/a.json": Data("claro".utf8), "assets/s.json": Data(#"{"k":"v"}"#.utf8)]
        let reader = Self.reader(plain, package: "p", versionCode: 1, allowPlainFallback: true, plainStringsPath: "assets/s.json")
        #if DEBUG
        XCTAssertTrue(Reader.fallbackAllowed(requested: true))
        XCTAssertEqual(try reader.bytes("assets/a.json"), Data("claro".utf8))
        XCTAssertEqual(try reader.string("k"), "v")
        XCTAssertThrowsError(try reader.bytes("assets/ausente.json")) { XCTAssertNil($0 as? SentomaruSealed.Failure) }
        #else
        XCTAssertFalse(Reader.fallbackAllowed(requested: true))
        XCTAssertThrowsError(try reader.bytes("assets/a.json")) { XCTAssertEqual($0 as? SentomaruSealed.Failure, .notSealed) }
        #endif
        XCTAssertFalse(Reader.fallbackAllowed(requested: false))
        let off = Self.reader(plain, package: "p", versionCode: 1)
        XCTAssertThrowsError(try off.bytes("assets/a.json")) { XCTAssertEqual($0 as? SentomaruSealed.Failure, .notSealed) }
        XCTAssertThrowsError(try off.string("k")) { XCTAssertEqual($0 as? SentomaruSealed.Failure, .notSealed) }
    }

    func testASealedPackageNeverFallsBackToPlain() throws {
        let vector = try XCTUnwrap((try vectors()["cases"] as! [[String: Any]]).first)
        var tree = entries(of: vector)
        tree["assets/nao-selado.json"] = Data("claro".utf8)
        let reader = Self.reader(tree, package: vector["package"] as! String, versionCode: vector["versionCode"] as! Int,
                                 allowPlainFallback: true)
        XCTAssertThrowsError(try reader.bytes("assets/nao-selado.json")) {
            XCTAssertEqual($0 as? SentomaruSealed.Failure, .notSealed)
        }
    }
}
