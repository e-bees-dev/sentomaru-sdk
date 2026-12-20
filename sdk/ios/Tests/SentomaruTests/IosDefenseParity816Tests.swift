import Foundation
@testable import Sentomaru
import XCTest

final class IosDefenseParity816Tests: XCTestCase {
    private let fixedDate = Date(timeIntervalSince1970: 1_793_275_200)

    private func cleanDeviceCollector() -> SignalsCollector {
        let env = SignalsEnvironment(
            runtime: .device,
            isTraced: { false },
            fileExists: { _ in false },
            canWriteOutsideSandbox: { false },
            loadedImages: { [] },
            platform: "ios",
            osVersion: { "18.2.0" },
            screens: { .init(captured: false, screenCount: 1) },
            activeCall: { false },
            dyldInsertSet: { false },
            fridaPortOpen: { false },
            mainImage: { nil },
            bundleHasFile: { _ in false },
            bundlePath: { "/var/containers/Bundle/Application/TEST/App.app" }
        )
        let date = fixedDate
        return SignalsCollector(environment: env, now: { date })
    }

    // MARK: - Fatia 3: installer_class (App Store, TestFlight, Enterprise, Ad-Hoc/Dev, TrollStore)

    func testInstallerClassAppStoreWithAndWithoutMaterializedReceipt() {
        let withReceipt = SentomaruInstallerClass.classify(
            runtime: .device, embeddedProfile: .none, signatureTeamId: "TEAM123456",
            receiptFilename: "receipt", at: fixedDate)
        XCTAssertEqual(withReceipt.state, .detected)
        XCTAssertEqual(withReceipt.detail["class"], "app_store")

        // Fresh App Store / MDM install where receipt is not materialized yet -> still app_store, never sideload
        let withoutReceipt = SentomaruInstallerClass.classify(
            runtime: .device, embeddedProfile: .none, signatureTeamId: "TEAM123456",
            receiptFilename: nil, at: fixedDate)
        XCTAssertEqual(withoutReceipt.state, .detected)
        XCTAssertEqual(withoutReceipt.detail["class"], "app_store")
    }

    func testInstallerClassTestFlightAndTrollStore() {
        let tf = SentomaruInstallerClass.classify(
            runtime: .device, embeddedProfile: .none, signatureTeamId: "TEAM123456",
            receiptFilename: "sandboxReceipt", at: fixedDate)
        XCTAssertEqual(tf.state, .detected)
        XCTAssertEqual(tf.detail["class"], "testflight")

        // TrollStore: no embedded.mobileprovision AND ad-hoc Mach-O (teamId == nil)
        let troll = SentomaruInstallerClass.classify(
            runtime: .device, embeddedProfile: .none, signatureTeamId: nil,
            receiptFilename: nil, at: fixedDate)
        XCTAssertEqual(troll.state, .detected)
        XCTAssertEqual(troll.detail["class"], "sideload_or_unknown")
    }

    func testInstallerClassEnterpriseAdHocAndSimulator() {
        let enterprisePlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>TeamIdentifier</key><array><string>ENT1234567</string></array>
          <key>ProvisionsAllDevices</key><true/>
        </dict></plist>
        """.data(using: .utf8)!
        let ent = SentomaruInstallerClass.classify(
            runtime: .device, embeddedProfile: .some(enterprisePlist), signatureTeamId: "ENT1234567",
            receiptFilename: nil, at: fixedDate)
        XCTAssertEqual(ent.detail["class"], "enterprise")

        let adhocPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>TeamIdentifier</key><array><string>DEV1234567</string></array>
          <key>ProvisionedDevices</key><array><string>00008110-001122334455</string></array>
        </dict></plist>
        """.data(using: .utf8)!
        let adhoc = SentomaruInstallerClass.classify(
            runtime: .device, embeddedProfile: .some(adhocPlist), signatureTeamId: "DEV1234567",
            receiptFilename: nil, at: fixedDate)
        XCTAssertEqual(adhoc.detail["class"], "adhoc_or_dev")

        let sim = SentomaruInstallerClass.classify(
            runtime: .simulator, embeddedProfile: .none, signatureTeamId: nil,
            receiptFilename: nil, at: fixedDate)
        XCTAssertEqual(sim.state, .unknown)
        XCTAssertEqual(sim.detail["partial"], "not_ios_device")
    }

    // MARK: - Fatia 4: location_mock (CarPlay false-positive regression)

    func testLocationMockDistinguishesSoftwareSimulatedFromCarPlayAccessory() {
        let collector = cleanDeviceCollector()

        let spoofed = collector.locationMock(flags: SentomaruLocationSourceFlags(isSimulatedBySoftware: true, isProducedByAccessory: false))
        XCTAssertEqual(spoofed.state, .detected)
        XCTAssertEqual(spoofed.detail["result"], "software_simulated")

        // CarPlay / external Bluetooth GPS MUST be UNKNOWN (never DETECTED)
        let carPlay = collector.locationMock(flags: SentomaruLocationSourceFlags(isSimulatedBySoftware: false, isProducedByAccessory: true))
        XCTAssertEqual(carPlay.state, .unknown)
        XCTAssertEqual(carPlay.detail["result"], "external_accessory")

        let clean = collector.locationMock(flags: SentomaruLocationSourceFlags(isSimulatedBySoftware: false, isProducedByAccessory: false))
        XCTAssertEqual(clean.state, .notDetected)
        XCTAssertEqual(clean.detail["result"], "none")

        let unavailable = collector.locationMock(flags: nil)
        XCTAssertEqual(unavailable.state, .unknown)
        XCTAssertEqual(unavailable.detail["result"], "unavailable")
    }

    // MARK: - Fatia 6: get-task-allow entitlement parsing in CodeSignatureReader

    func testCodeSignatureReaderParsesGetTaskAllowEntitlement() {
        let cd = makeMinimalCodeDirectory(identifier: "br.com.ebees.exampleapp", teamId: "TEAM123456")
        let entTrue = makeEntitlementsBlob(getTaskAllow: true)
        let entFalse = makeEntitlementsBlob(getTaskAllow: false)

        let factsTrue = CodeSignatureReader.superBlob(makeSuperBlob(cd: cd, entitlements: entTrue))
        XCTAssertEqual(factsTrue?.getTaskAllow, true)

        let factsFalse = CodeSignatureReader.superBlob(makeSuperBlob(cd: cd, entitlements: entFalse))
        XCTAssertEqual(factsFalse?.getTaskAllow, false)

        let factsNone = CodeSignatureReader.superBlob(makeSuperBlob(cd: cd, entitlements: nil))
        XCTAssertNil(factsNone?.getTaskAllow)
    }

    // MARK: - Header budget guard (ExampleApp fitsHeader <= 4096 bytes)

    func testFullIosSnapshotFitsWithinMaxHeaderLength() throws {
        let collector = cleanDeviceCollector()
        let snapshot = collector.snapshot(
            rasp: false,
            appIntegrity: false,
            screen: true,
            session: true,
            instrumentation: true,
            binaryIntegrity: true,
            iosRasp: true,
            bundleIntegrity: SentomaruBundleIntegrity.Expected(),
            installerClass: true,
            appDebuggable: true,
            locationFlags: SentomaruLocationSourceFlags(isSimulatedBySoftware: false, isProducedByAccessory: false)
        )
        let json = try snapshot.headerValue()
        XCTAssertLessThanOrEqual(json.utf8.count, SignalsSnapshot.maxHeaderLength,
                                 "Full iOS snapshot must fit inside x-sentomaru-signals 4096-byte budget")
        let ids = Set(snapshot.observations.map(\.capabilityId))
        XCTAssertTrue(ids.contains("bundle_integrity"))
        XCTAssertTrue(ids.contains("installer_class"))
        XCTAssertTrue(ids.contains("location_mock"))
        XCTAssertTrue(ids.contains("app_debuggable"))
    }

    // MARK: - Synthetic Mach-O SuperBlob helpers

    private func be32(_ v: UInt32) -> Data {
        var x = v.bigEndian
        return Data(bytes: &x, count: 4)
    }

    private func makeMinimalCodeDirectory(identifier: String, teamId: String) -> Data {
        let identData = Data(identifier.utf8) + Data([0])
        let teamData = Data(teamId.utf8) + Data([0])
        let identOffset: UInt32 = 52
        let teamOffset: UInt32 = identOffset + UInt32(identData.count)
        let hashOffset: UInt32 = teamOffset + UInt32(teamData.count)
        let totalLen: UInt32 = hashOffset
        var d = Data()
        d.append(be32(0xFADE_0C02)) // magic
        d.append(be32(totalLen))    // length
        d.append(be32(0x20200))     // version (has teamOffset)
        d.append(be32(0))           // flags
        d.append(be32(hashOffset))  // hashOffset
        d.append(be32(identOffset)) // identOffset
        d.append(be32(0))           // nSpecialSlots
        d.append(be32(0))           // nCodeSlots
        d.append(be32(0))           // codeLimit
        d.append(contentsOf: [32, 2, 0, 12]) // hashSize=32, hashType=2 (SHA-256), platform=0, pageSize=12
        d.append(be32(0))           // spare2
        d.append(be32(0))           // scatterOffset
        d.append(be32(teamOffset))  // teamOffset
        d.append(identData)
        d.append(teamData)
        return d
    }

    private func makeEntitlementsBlob(getTaskAllow: Bool) -> Data {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>get-task-allow</key><\(getTaskAllow ? "true" : "false")/></dict></plist>
        """.data(using: .utf8)!
        var d = Data()
        d.append(be32(0xFADE_7171))
        d.append(be32(UInt32(8 + xml.count)))
        d.append(xml)
        return d
    }

    private func makeSuperBlob(cd: Data, entitlements: Data?) -> Data {
        var blobs: [(UInt32, Data)] = [(UInt32(0), cd)]
        if let entitlements { blobs.append((UInt32(5), entitlements)) }
        let headerSize = 12 + blobs.count * 8
        var offsets: [UInt32] = []
        var cur = headerSize
        for (_, b) in blobs {
            offsets.append(UInt32(cur))
            cur += b.count
        }
        var out = Data()
        out.append(be32(0xFADE_0CC0))
        out.append(be32(UInt32(cur)))
        out.append(be32(UInt32(blobs.count)))
        for (idx, (type, _)) in blobs.enumerated() {
            out.append(be32(type))
            out.append(be32(offsets[idx]))
        }
        for (_, b) in blobs { out.append(b) }
        return out
    }
}
