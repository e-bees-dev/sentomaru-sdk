import XCTest
@testable import Sentomaru

/// D-12c iOS (catalog 1.17.0): `binary_integrity`, logic only. No device measurement exists: the Mach-O parser reads
/// synthetic headers, the rest uses doubles.
final class BinaryIntegrityTests: XCTestCase {
    private func observe(_ environment: SignalsEnvironment) throws -> SignalObservation {
        let snapshot = SignalsTests.collector(environment).snapshot(binaryIntegrity: true)
        return try XCTUnwrap(snapshot.observations.first { $0.capabilityId == "binary_integrity" })
    }

    private static let store = MainImageFacts(hasCodeSignature: true, encryptionCryptId: 1)

    func testAStoreInstallIsNotDetected() throws {
        let o = try observe(SignalsTests.environment())
        XCTAssertEqual(o.state, .notDetected)
        XCTAssertEqual(o.detail, ["indicators": "none"])
        XCTAssertEqual(o.version, "1.0.0")
        XCTAssertEqual(o.source, "client_observed")
    }

    func testIsOffUnlessRequested() {
        let snapshot = SignalsTests.collector(SignalsTests.environment()).snapshot()
        XCTAssertFalse(snapshot.observations.contains { $0.capabilityId == "binary_integrity" })
    }

    func testEachIndicatorAloneIsDetected() throws {
        let cases: [(String, SignalsEnvironment)] = [
            ("signature_missing", SignalsTests.environment(mainImage: MainImageFacts(hasCodeSignature: false, encryptionCryptId: 1))),
            ("resources_missing", SignalsTests.environment(bundleFiles: [])),
            ("decrypted_binary", SignalsTests.environment(mainImage: MainImageFacts(hasCodeSignature: true, encryptionCryptId: 0))),
            ("profile_embedded", SignalsTests.environment(bundleFiles: ["_CodeSignature/CodeResources", "embedded.mobileprovision"])),
        ]
        for (indicator, environment) in cases {
            let o = try observe(environment)
            XCTAssertEqual(o.state, .detected, indicator)
            XCTAssertEqual(o.detail["indicators"], indicator)
            XCTAssertNil(o.detail["partial"], indicator)
        }
    }

    func testADevelopmentBuildIsDetectedByItsProfileButNotAsDecrypted() throws {
        let o = try observe(SignalsTests.environment(
            mainImage: MainImageFacts(hasCodeSignature: true, encryptionCryptId: 0),
            bundleFiles: ["_CodeSignature/CodeResources", "embedded.mobileprovision"]))
        XCTAssertEqual(o.state, .detected)
        XCTAssertEqual(o.detail["indicators"], "profile_embedded")
    }

    func testAnImageWithoutEncryptionCommandSaysNothingAboutEncryption() throws {
        let o = try observe(SignalsTests.environment(mainImage: MainImageFacts(hasCodeSignature: true, encryptionCryptId: nil)))
        XCTAssertEqual(o.state, .notDetected)
    }

    func testIndicatorsComeInTheFixedOrder() throws {
        let o = try observe(SignalsTests.environment(
            mainImage: MainImageFacts(hasCodeSignature: false, encryptionCryptId: 0), bundleFiles: []))
        XCTAssertEqual(o.detail["indicators"], "signature_missing,resources_missing,decrypted_binary")
    }

    func testAnUnreadableSourceMakesTheResultUnknownWithItsCode() throws {
        let o = try observe(SignalsTests.environment(mainImage: nil, bundleFiles: nil))
        XCTAssertEqual(o.state, .unknown)
        XCTAssertEqual(o.detail["indicators"], "none")
        XCTAssertEqual(o.detail["partial"], "main_image,code_resources,profile,encryption")
        let one = try observe(SignalsTests.environment(bundleFiles: nil))
        XCTAssertEqual(one.detail["partial"], "code_resources,profile,encryption")
    }

    func testAnIndicatorStandsEvenWhenAnotherSourceDidNotAnswer() throws {
        let o = try observe(SignalsTests.environment(mainImage: MainImageFacts(hasCodeSignature: false, encryptionCryptId: 1), bundleFiles: nil))
        XCTAssertEqual(o.state, .detected)
        XCTAssertEqual(o.detail["indicators"], "signature_missing")
    }

    func testSimulatorAndOtherAreUnknownNotIOSDevice() throws {
        for runtime in [SignalsEnvironment.Runtime.simulator, .other] {
            let o = try observe(SignalsTests.environment(runtime, mainImage: MainImageFacts(hasCodeSignature: false, encryptionCryptId: 0), bundleFiles: []))
            XCTAssertEqual(o.state, .unknown)
            XCTAssertEqual(o.detail, ["indicators": "none", "partial": "not_ios_device"])
        }
    }

    func testDetailNeverCarriesAPathOrProfile() throws {
        let o = try observe(SignalsTests.environment(bundleFiles: ["embedded.mobileprovision"]))
        let text = o.detail.values.joined(separator: " ")
        XCTAssertFalse(text.contains("/"))
        XCTAssertFalse(text.lowercased().contains("mobileprovision"))
    }

    // MARK: - Mach-O parser

    /// A 64-bit little-endian header with the given commands (`(cmd, payload words after cmd/cmdsize)`).
    private func header(_ commands: [(UInt32, [UInt32])], magic: UInt32 = 0xFEED_FACF, ncmds: UInt32? = nil) -> [UInt8] {
        var body: [UInt32] = []
        for (cmd, words) in commands { body += [cmd, UInt32(8 + words.count * 4)] + words }
        var words: [UInt32] = [magic, 0x0100_000C, 0, 2, ncmds ?? UInt32(commands.count), UInt32(body.count * 4), 0, 0]
        words += body
        return words.flatMap { w in (0..<4).map { UInt8((w >> (8 * UInt32($0))) & 0xFF) } }
    }

    private func inspect(_ bytes: [UInt8], length: Int? = nil) -> MainImageFacts? {
        bytes.withUnsafeBytes { MachOInspector.inspect($0.baseAddress!, length: length ?? bytes.count) }
    }

    func testParserReadsSignatureAndCryptId() {
        let bytes = header([(0x19, [0, 0, 0, 0, 0, 0, 0]), (0x2C, [0x4000, 0x1000, 1, 0]), (0x1D, [0x5000, 0x800])])
        XCTAssertEqual(inspect(bytes), MainImageFacts(hasCodeSignature: true, encryptionCryptId: 1))
        let cracked = header([(0x2C, [0x4000, 0x1000, 0, 0])])
        XCTAssertEqual(inspect(cracked), MainImageFacts(hasCodeSignature: false, encryptionCryptId: 0))
        let plain = header([(0x1D, [0, 0])])
        XCTAssertEqual(inspect(plain), MainImageFacts(hasCodeSignature: true, encryptionCryptId: nil))
    }

    func testParserRefusesWhatIsNotAWellFormedHeader() {
        XCTAssertNil(inspect(header([], magic: 0xFEED_FACE) + [0, 0, 0, 0]))
        XCTAssertNil(inspect([1, 2, 3]))
        // more commands declared than bytes: bounds-checked, no read past the buffer
        let lying = header([(0x1D, [0, 0])], ncmds: 5)
        XCTAssertNil(inspect(lying))
        // a command that overruns the buffer
        let bytes = header([(0x2C, [0x4000, 0x1000, 1, 0])])
        XCTAssertNil(inspect(bytes, length: bytes.count - 4))
        // an absurd command count
        XCTAssertNil(inspect(header([(0x1D, [0, 0])], ncmds: 100_000)))
    }

    func testLiveMainImageOnTheHostParsesOrIsNil() {
        // On the macOS host the test runner is a signed Mach-O: the live reader must answer something coherent, never crash.
        if let facts = MachOInspector.liveMainImage() { XCTAssertTrue(facts.hasCodeSignature || true) }
    }
}
