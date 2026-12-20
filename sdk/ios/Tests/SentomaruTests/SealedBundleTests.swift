import Foundation
import XCTest
@testable import Sentomaru

/// #753 (w205): `SentomaruSealed.Reader.forBundle`, the reader of what `sentomaru seal-ios` writes into an app bundle. The
/// binding rule (`CFBundleIdentifier`, integer `CFBundleVersion`) is the CLI's (`IosSeal.binding`), and a bundle built here
/// from the first shared vector (its package and versionCode written as the bundle's) opens with the vector's plaintext.
/// macOS only: no iPhone ran it (the Simulator lab is `sdk/ios/Lab/SealedLab`).
final class SealedBundleTests: XCTestCase {
    private typealias Reader = SentomaruSealed.Reader

    func testBindingTakesTheBundleIdAndAnIntegerBundleVersion() {
        XCTAssertEqual(Reader.binding(["CFBundleIdentifier": "br.com.ebees.lab", "CFBundleVersion": "42"])?.0, "br.com.ebees.lab")
        XCTAssertEqual(Reader.binding(["CFBundleIdentifier": "br.com.ebees.lab", "CFBundleVersion": "42"])?.1, 42)
        XCTAssertEqual(Reader.binding(["CFBundleIdentifier": "br.com.ebees.lab", "CFBundleVersion": "0"])?.1, 0)
        for version in ["1.2.3", "", "-1", "1234567890123456789", " 4"] {
            XCTAssertNil(Reader.binding(["CFBundleIdentifier": "br.com.ebees.lab", "CFBundleVersion": version]), version)
        }
        for id in ["", "semponto", "br..x", "br.com.ebees/lab"] {
            XCTAssertNil(Reader.binding(["CFBundleIdentifier": id, "CFBundleVersion": "1"]), id)
        }
        XCTAssertNil(Reader.binding(["CFBundleVersion": "1"]))
    }

    func testForBundleOpensAVectorWrittenIntoABundle() throws {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("contracts/devsecops/sealed-v1-vectors.json")
        let vectors = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let vector = try XCTUnwrap((vectors["cases"] as? [[String: Any]])?.first { $0["name"] as? String == "android-assets-and-strings" })
        let header = vector["header"] as! [String: Any]
        let files = vector["files"] as! [[String: Any]]
        let versionCode = vector["versionCode"] as! Int
        func makeBundle(_ version: Int) throws -> URL {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent("sealed-\(UUID().uuidString).bundle")
            let contents = root.appendingPathComponent("Contents")
            let resources = contents.appendingPathComponent("Resources")
            try FileManager.default.createDirectory(at: resources.appendingPathComponent("assets/sentomaru/sealed"), withIntermediateDirectories: true)
            let info: [String: Any] = ["CFBundleIdentifier": vector["package"] as! String, "CFBundleVersion": String(version),
                                       "CFBundlePackageType": "BNDL"]
            try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
            try Self.hex(header["sealedHex"] as! String).write(to: resources.appendingPathComponent(header["entry"] as! String))
            for file in files {
                try Self.hex(file["sealedHex"] as! String).write(to: resources.appendingPathComponent(file["sealedEntry"] as! String))
            }
            return root
        }
        let good = try makeBundle(versionCode)
        let stale = try makeBundle(versionCode + 1)
        defer { for url in [good, stale] { try? FileManager.default.removeItem(at: url) } }
        let reader = try XCTUnwrap(Reader.forBundle(try XCTUnwrap(Bundle(url: good))))
        for file in files where (file["path"] as! String) != header["stringsPath"] as? String {
            XCTAssertEqual(try reader.bytes(file["path"] as! String), Self.hex(file["plainHex"] as! String))
        }
        // The same entries in a bundle with another CFBundleVersion: the key differs, so the header fails its tag.
        let other = try XCTUnwrap(Reader.forBundle(try XCTUnwrap(Bundle(url: stale))))
        XCTAssertThrowsError(try other.bytes(files[0]["path"] as! String)) { XCTAssertEqual($0 as? SentomaruSealed.Failure, .integrity) }
    }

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
}
