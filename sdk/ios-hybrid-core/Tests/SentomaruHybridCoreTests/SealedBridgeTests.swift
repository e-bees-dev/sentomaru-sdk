import Foundation
@testable import SentomaruHybridCore
import XCTest

/// #840: `sealedConfigure`/`sealedLoad`/`sealedString` of the iOS hybrid core over the shared sealed vectors
/// (`contracts/devsecops/sealed-v1-vectors.json`, the ones the Kotlin, Dart, C#, Python and Swift readers read), with the
/// refusals of the Android hybrid core. Host only: a bundle built in a temporary folder, no app, no device.
final class SealedBridgeTests: XCTestCase {
    private func vector(_ name: String) throws -> [String: Any] {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../contracts/devsecops/sealed-v1-vectors.json").standardized
        let all = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        return try XCTUnwrap((all["cases"] as? [[String: Any]])?.first { $0["name"] as? String == name })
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

    /// A flat bundle (iOS layout) as `sentomaru seal-ios` writes it, bound to the vector's package and versionCode.
    private func bundle(_ vector: [String: Any], versionOffset: Int = 0, sealed: Bool = true,
                        plain: [String: Data] = [:]) throws -> Bundle {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sealed-\(UUID().uuidString).app")
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        func write(_ name: String, _ data: Data) throws {
            let url = dir.appendingPathComponent(name)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url)
        }
        let info: [String: Any] = ["CFBundleIdentifier": vector["package"] as! String,
                                   "CFBundleVersion": String((vector["versionCode"] as! Int) + versionOffset)]
        try write("Info.plist", PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0))
        if sealed {
            let header = vector["header"] as! [String: Any]
            try write(header["entry"] as! String, Self.hex(header["sealedHex"] as! String))
            for file in vector["files"] as! [[String: Any]] {
                try write(file["sealedEntry"] as! String, Self.hex(file["sealedHex"] as! String))
            }
        }
        for (name, data) in plain { try write(name, data) }
        return try XCTUnwrap(Bundle(url: dir))
    }

    private func call(_ bridge: SentomaruHybridBridge, _ method: String, _ args: [String: Any]?) async -> BridgeReply {
        await withCheckedContinuation { continuation in bridge.handle(method, args) { continuation.resume(returning: $0) } }
    }

    private func assertCode(_ bridge: SentomaruHybridBridge, _ method: String, _ args: [String: Any]?, _ code: String,
                            file: StaticString = #filePath, line: UInt = #line) async {
        let reply = await call(bridge, method, args)
        XCTAssertEqual(reply.kind, .failure, "\(method) \(args ?? [:])", file: file, line: line)
        XCTAssertEqual(reply.code, code, "\(method) \(args ?? [:])", file: file, line: line)
    }

    func testLoadAndStringOpenTheSharedVectors() async throws {
        for name in ["android-assets-and-strings", "flutter-asset-without-strings"] {
            let vector = try vector(name)
            let bridge = SentomaruHybridBridge(sealedBundle: try bundle(vector))
            for file in vector["files"] as! [[String: Any]] {
                let path = file["path"] as! String
                let reply = await call(bridge, "sealedLoad", ["key": path])
                XCTAssertEqual(reply.kind, .success, "\(name) \(path): \(reply.code ?? "")")
                XCTAssertEqual(reply.value as? Data, Self.hex(file["plainHex"] as! String), "\(name) \(path)")
            }
            for lookup in vector["lookups"] as! [[String: Any]] {
                let reply = await call(bridge, "sealedString", ["key": lookup["key"] as! String])
                XCTAssertEqual(reply.kind, .success, "\(name): \(reply.code ?? "")")
                XCTAssertEqual(reply.value as? String, lookup["value"] as? String, name)
            }
        }
    }

    /// The JavaScript facades reach the core through the text entry: bytes leave as canonical Base64.
    func testSealedLoadCrossesTheTextBridgeAsBase64() async throws {
        let vector = try vector("android-assets-and-strings")
        let file = try XCTUnwrap((vector["files"] as? [[String: Any]])?.first)
        let text = SentomaruTextBridge(core: SentomaruHybridBridge(sealedBundle: try bundle(vector)))
        let args = try XCTUnwrap(String(data: JSONSerialization.data(withJSONObject: ["key": file["path"] as! String]), encoding: .utf8))
        let reply = text.callBlocking("sealedLoad", argsJSON: args, timeoutMs: 5_000)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(reply.utf8)) as? [String: Any])
        XCTAssertEqual(object["value"] as? String, Self.hex(file["plainHex"] as! String).base64EncodedString())
        // A JSON boolean is a boolean for `sealedConfigure`; a number is not.
        let ok = text.callBlocking("sealedConfigure", argsJSON: #"{"allowPlainFallback":true}"#, timeoutMs: 5_000)
        XCTAssertEqual(ok, #"{"value":null}"#)
        let bad = text.callBlocking("sealedConfigure", argsJSON: #"{"allowPlainFallback":1}"#, timeoutMs: 5_000)
        XCTAssertTrue(bad.contains("InvalidArgument"), bad)
    }

    func testBadArgumentsAreRefusedAsOnAndroid() async throws {
        let bridge = SentomaruHybridBridge(sealedBundle: try bundle(try vector("android-assets-and-strings")))
        for method in ["sealedLoad", "sealedString"] {
            await assertCode(bridge, method, nil, "InvalidArgument")
            for key in ["", "/assets/a", "assets//a", "assets/./a", "assets/../a", String(repeating: "a", count: 513)] {
                await assertCode(bridge, method, ["key": key], "InvalidArgument")
            }
            await assertCode(bridge, method, ["key": 7], "InvalidArgument")
        }
        // Outside `assets/` the SDK reader would trap; the core answers what Android answers.
        await assertCode(bridge, "sealedLoad", ["key": "dados/a.bin"], "ChannelError")
        await assertCode(bridge, "sealedLoad", ["key": "assets"], "ChannelError")
        await assertCode(bridge, "sealedConfigure", [:], "InvalidArgument")
        await assertCode(bridge, "sealedConfigure", ["allowPlainFallback": "sim"], "InvalidArgument")
        await assertCode(bridge, "sealedConfigure", ["allowPlainFallback": false, "plainStringsKey": "../a"], "InvalidArgument")
        await assertCode(bridge, "sealedConfigure", ["allowPlainFallback": false, "plainStringsKey": "a.json"], "ChannelError")
    }

    func testTheFormatFailuresKeepTheContractCodes() async throws {
        let vector = try vector("android-assets-and-strings")
        let path = try XCTUnwrap((vector["files"] as? [[String: Any]])?.first?["path"] as? String)
        await assertCode(SentomaruHybridBridge(sealedBundle: try bundle(vector, versionOffset: 1)), "sealedLoad", ["key": path], "integrity")
        await assertCode(SentomaruHybridBridge(sealedBundle: try bundle(vector, sealed: false)), "sealedLoad", ["key": path], "not-sealed")
        // A bundle without the iOS binding (an empty folder) holds nothing sealed.
        let empty = FileManager.default.temporaryDirectory.appendingPathComponent("empty-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: empty) }
        await assertCode(SentomaruHybridBridge(sealedBundle: try XCTUnwrap(Bundle(url: empty))), "sealedLoad", ["key": path], "not-sealed")
    }

    /// The plain fallback (D-14x10) exists in a `DEBUG` build of the SDK only, which is what `swift test` builds.
    func testPlainFallbackOfADebugBuild() async throws {
        let vector = try vector("android-assets-and-strings")
        let plain = Data([1, 2, 3])
        let bridge = SentomaruHybridBridge(sealedBundle: try bundle(vector, sealed: false, plain: [
            "assets/dados/a.bin": plain, "assets/textos.json": Data(#"{"ola":"mundo"}"#.utf8),
        ]))
        await assertCode(bridge, "sealedLoad", ["key": "assets/dados/a.bin"], "not-sealed")
        let configured = await call(bridge, "sealedConfigure", ["allowPlainFallback": true, "plainStringsKey": "assets/textos.json"])
        XCTAssertEqual(configured, .success(nil))
        let loaded = await call(bridge, "sealedLoad", ["key": "assets/dados/a.bin"])
        XCTAssertEqual(loaded.value as? Data, plain)
        let string = await call(bridge, "sealedString", ["key": "ola"])
        XCTAssertEqual(string.value as? String, "mundo")
        await assertCode(bridge, "sealedLoad", ["key": "assets/dados/ausente.bin"], "AssetNotFound")
    }

    func testADetachedBridgeDropsTheReply() async throws {
        let bridge = SentomaruHybridBridge(sealedBundle: try bundle(try vector("android-assets-and-strings")))
        bridge.detach()
        let silent = expectation(description: "no reply")
        silent.isInverted = true
        bridge.handle("sealedLoad", ["key": "assets/a"]) { _ in silent.fulfill() }
        await fulfillment(of: [silent], timeout: 0.3)
    }
}
