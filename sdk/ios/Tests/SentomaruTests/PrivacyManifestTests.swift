import Foundation
import XCTest

/// w225-3 M2: every Apple "required reason" API the iOS sources use is declared in the privacy manifest that ships with the
/// module using it. Source scan on the host: comments and string literals are not uses. The list and the reason codes are
/// Apple's ("Describing use of required reason API",
/// https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api; read on 21/12/2026).
final class PrivacyManifestTests: XCTestCase {
    private static let sdk = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../..").standardized

    private static let manifest = "ios/Sources/Sentomaru/PrivacyInfo.xcprivacy"
    private static let flutterManifest = "flutter/sentomaru_flutter/ios/Resources/PrivacyInfo.xcprivacy"

    /// The sources that ship in an app. `ios/Sources/Sentomaru` has the manifest; the others ship none, so a use there fails
    /// whatever the manifest says. The Flutter pod compiles SDK and bridge into one module with one manifest.
    private static let withManifest = ["ios/Sources/Sentomaru"]
    private static let withoutManifest = [
        "ios/Sources/SentomaruCore", "ios-hybrid-core/Sources", "react-native/ios-bridge/Sources",
        "react-native/ios-bridge/CocoaPodsBridge", "capacitor/ios-bridge/Sources", "capacitor/ios-bridge/Shim",
        "capacitor/ios-bridge/CocoaPodsBridge", "cordova/ios-bridge/Sources", "cordova/ios-bridge/Shim", "kmp/ios-bridge/Sources",
    ]

    private static func function(_ names: String) -> String { "(?:(?<![.\\w])|\\bDarwin\\.)(?:\(names))\\b" }

    private static let apis: [String: [String]] = [
        "NSPrivacyAccessedAPICategoryFileTimestamp": [
            function("stat|fstat|fstatat|lstat|getattrlist|getattrlistbulk|fgetattrlist|getattrlistat"),
            "\\bcreationDate(?:Key)?\\b", "\\bmodificationDate\\b", "\\bfileModificationDate\\b", "\\bcontentModificationDateKey\\b",
        ],
        "NSPrivacyAccessedAPICategorySystemBootTime": ["\\bsystemUptime\\b", "\\bmach_absolute_time\\b"],
        "NSPrivacyAccessedAPICategoryDiskSpace": [
            "\\bvolume(?:Available|Total)Capacity\\w*Key\\b", "\\bsystem(?:FreeSize|Size)\\b",
            function("statfs|statvfs|fstatfs|fstatvfs|getattrlist|fgetattrlist|getattrlistat"),
        ],
        "NSPrivacyAccessedAPICategoryActiveKeyboards": ["\\bactiveInputModes\\b"],
        "NSPrivacyAccessedAPICategoryUserDefaults": ["\\b(?:NS)?UserDefaults\\b", "@AppStorage\\b"],
    ]

    /// Code only: block comments, line comments and string literals removed.
    static func code(_ source: String) -> String {
        source.replacingOccurrences(of: #"(?s)/\*.*?\*/|"(?:\\.|[^"\\\n])*"|//[^\n]*"#, with: " ", options: .regularExpression)
    }

    static func categories(in source: String) -> Set<String> {
        let text = code(source)
        return Set(apis.filter { $0.value.contains { text.range(of: $0, options: .regularExpression) != nil } }.keys)
    }

    private func declared(_ path: String) throws -> [String: [String]] {
        let data = try Data(contentsOf: Self.sdk.appendingPathComponent(path))
        let plist = try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        let entries = try XCTUnwrap(plist["NSPrivacyAccessedAPITypes"] as? [[String: Any]])
        return Dictionary(uniqueKeysWithValues: try entries.map { entry in
            (try XCTUnwrap(entry["NSPrivacyAccessedAPIType"] as? String),
             try XCTUnwrap(entry["NSPrivacyAccessedAPITypeReasons"] as? [String]))
        })
    }

    private func used(_ roots: [String]) throws -> Set<String> {
        var found: Set<String> = []
        for root in roots {
            let url = Self.sdk.appendingPathComponent(root)
            guard let files = FileManager.default.enumerator(atPath: url.path) else { continue }
            var read = 0
            for case let name as String in files where [".swift", ".m", ".mm", ".h", ".c"].contains(where: name.hasSuffix) {
                found.formUnion(Self.categories(in: try String(contentsOf: url.appendingPathComponent(name), encoding: .utf8)))
                read += 1
            }
            XCTAssertGreaterThan(read, 0, "nothing read under \(root): the guard would pass on an empty scan")
        }
        return found
    }

    func testWhatTheSdkUsesIsExactlyWhatItDeclares() throws {
        let declared = try declared(Self.manifest)
        XCTAssertEqual(try used(Self.withManifest), Set(declared.keys), "declare each used API, and nothing that is not used")
        XCTAssertEqual(declared["NSPrivacyAccessedAPICategoryUserDefaults"], ["CA92.1"])
    }

    func testModulesWithoutAManifestUseNone() throws {
        XCTAssertEqual(try used(Self.withoutManifest), [])
        // The Flutter bridge: covered by the Flutter manifest (the SDK sources under Classes are the links to the SDK).
        XCTAssertEqual(try used(["flutter/sentomaru_flutter/ios/Classes"]).subtracting(try declared(Self.flutterManifest).keys), [])
    }

    /// The enrollment declares `deviceId` by default and the server keeps a pseudonym of it: collected, not tracking.
    func testTheDeviceIdentifierIsDeclaredAsCollected() throws {
        let data = try Data(contentsOf: Self.sdk.appendingPathComponent(Self.manifest))
        let plist = try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        let collected = try XCTUnwrap(plist["NSPrivacyCollectedDataTypes"] as? [[String: Any]])
        XCTAssertEqual(collected.compactMap { $0["NSPrivacyCollectedDataType"] as? String }, ["NSPrivacyCollectedDataTypeDeviceID"])
        XCTAssertEqual(collected.first?["NSPrivacyCollectedDataTypeTracking"] as? Bool, false)
        XCTAssertEqual(plist["NSPrivacyTracking"] as? Bool, false)
    }

    func testTheFlutterManifestIsTheSdkOne() throws {
        XCTAssertEqual(try Data(contentsOf: Self.sdk.appendingPathComponent(Self.flutterManifest)),
                       try Data(contentsOf: Self.sdk.appendingPathComponent(Self.manifest)))
    }

    func testTheManifestIsPackaged() throws {
        func text(_ path: String) throws -> String { try String(contentsOf: Self.sdk.appendingPathComponent(path), encoding: .utf8) }
        for package in ["ios/Package.swift", "cordova/Package.swift"] {
            XCTAssertTrue(try text(package).contains(#".copy("PrivacyInfo.xcprivacy")"#), package)
        }
        XCTAssertTrue(try text("Sentomaru.podspec").contains(Self.manifest), "Sentomaru.podspec")
        XCTAssertTrue(try text("flutter/sentomaru_flutter/ios/sentomaru_flutter.podspec").contains("Resources/PrivacyInfo.xcprivacy"))
        XCTAssertEqual(try Data(contentsOf: Self.sdk.appendingPathComponent("cordova/ios/Sources/Sentomaru/PrivacyInfo.xcprivacy")),
                       try Data(contentsOf: Self.sdk.appendingPathComponent(Self.manifest)))
    }

    /// The guard catches what it claims to catch, and only code.
    func testTheScanSeesUsesAndIgnoresCommentsAndStrings() {
        XCTAssertEqual(Self.categories(in: "let f: @convention(c) (P) -> Int32 = stat"), ["NSPrivacyAccessedAPICategoryFileTimestamp"])
        XCTAssertEqual(Self.categories(in: "_ = Darwin.stat(path, &s)"), ["NSPrivacyAccessedAPICategoryFileTimestamp"])
        XCTAssertEqual(Self.categories(in: "ProcessInfo.processInfo.systemUptime"), ["NSPrivacyAccessedAPICategorySystemBootTime"])
        XCTAssertEqual(Self.categories(in: "attributes[.systemFreeSize]"), ["NSPrivacyAccessedAPICategoryDiskSpace"])
        XCTAssertEqual(Self.categories(in: "UITextInputMode.activeInputModes"), ["NSPrivacyAccessedAPICategoryActiveKeyboards"])
        XCTAssertEqual(Self.categories(in: "UserDefaults.standard"), ["NSPrivacyAccessedAPICategoryUserDefaults"])
        XCTAssertEqual(Self.categories(in: "// stat UserDefaults\n/* systemUptime */ let names = [\"stat\"]; self.stats(1)"), [])
    }
}
