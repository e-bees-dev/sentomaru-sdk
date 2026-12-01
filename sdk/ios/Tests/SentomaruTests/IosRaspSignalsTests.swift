import XCTest
@testable import Sentomaru

/// iOS RASP (catalog 1.18.0): `jailbreak_artifacts` and `dyld_injection`, logic only; nothing was measured on a device.
final class IosRaspSignalsTests: XCTestCase {
    private func observe(_ id: String, _ environment: SignalsEnvironment) throws -> SignalObservation {
        let snapshot = SignalsTests.collector(environment).snapshot(iosRasp: true)
        return try XCTUnwrap(snapshot.observations.first { $0.capabilityId == id })
    }

    func testOffUnlessRequested() {
        let snapshot = SignalsTests.collector(SignalsTests.environment()).snapshot()
        XCTAssertFalse(snapshot.observations.contains { SignalsCollector.iosRaspCapabilityIds.contains($0.capabilityId) })
    }

    func testBothIdsComeInOrderAndAreCleanOnACleanDevice() throws {
        let snapshot = SignalsTests.collector(SignalsTests.environment()).snapshot(iosRasp: true)
        XCTAssertEqual(snapshot.observations.suffix(2).map(\.capabilityId), ["jailbreak_artifacts", "dyld_injection"])
        for id in SignalsCollector.iosRaspCapabilityIds {
            let o = try observe(id, SignalsTests.environment())
            XCTAssertEqual(o.state, .notDetected, id)
            XCTAssertEqual(o.detail, ["indicators": "none"], id)
            XCTAssertEqual(o.version, "1.0.0")
            XCTAssertEqual(o.source, "client_observed")
        }
    }

    // MARK: - jailbreak_artifacts

    func testEachArtifactKindAloneIsDetected() throws {
        let cases: [(String, SignalsEnvironment)] = [
            ("package_manager", SignalsTests.environment(paths: ["/Applications/Sileo.app"])),
            ("package_manager", SignalsTests.environment(paths: ["/private/var/lib/apt"])),
            ("remote_shell", SignalsTests.environment(paths: ["/usr/sbin/sshd"])),
            ("rootful_path", SignalsTests.environment(paths: ["/Library/MobileSubstrate/MobileSubstrate.dylib"])),
            ("rootless_path", SignalsTests.environment(paths: ["/var/jb"])),
            ("sandbox_write", SignalsTests.environment(write: true)),
        ]
        for (indicator, environment) in cases {
            let o = try observe("jailbreak_artifacts", environment)
            XCTAssertEqual(o.state, .detected, indicator)
            XCTAssertEqual(o.detail["indicators"], indicator)
        }
    }

    func testArtifactIndicatorsComeInTheFixedOrderAndNeverCarryAPath() throws {
        let o = try observe("jailbreak_artifacts", SignalsTests.environment(
            paths: ["/var/jb", "/bin/bash", "/Applications/Cydia.app", "/var/binpack"], write: true))
        XCTAssertEqual(o.detail["indicators"], "package_manager,remote_shell,rootless_path,sandbox_write")
        XCTAssertFalse(o.detail.values.joined().contains("/"))
    }

    func testTheWriteAttemptIsTheOneOfRootIndicatedNotASecondOne() {
        let probe = SignalsTests.Probe()
        let environment = SignalsTests.environment(write: true, probe: probe)
        _ = SignalsTests.collector(environment).snapshot(iosRasp: true)
        XCTAssertEqual(probe.lock.withLock { probe.writes }, 1)
    }

    func testSimulatorAndOtherAreUnknownNotIOSDevice() throws {
        for runtime in [SignalsEnvironment.Runtime.simulator, .other] {
            for id in SignalsCollector.iosRaspCapabilityIds {
                let o = try observe(id, SignalsTests.environment(runtime, paths: ["/var/jb"], write: true, dyldInsert: true))
                XCTAssertEqual(o.state, .unknown, id)
                XCTAssertEqual(o.detail, ["indicators": "none", "partial": "not_ios_device"], id)
            }
        }
    }

    // MARK: - dyld_injection

    private static let app = "/private/var/containers/Bundle/Application/X/App.app"

    func testEachInjectionIndicatorAloneIsDetected() throws {
        let cases: [(String, SignalsEnvironment)] = [
            ("insert_env", SignalsTests.environment(dyldInsert: true)),
            ("hook_image", SignalsTests.environment(images: ["/usr/lib/libSystem.B.dylib", Self.app + "/Frameworks/libellekit.dylib"])),
            ("hook_image", SignalsTests.environment(images: ["/var/jb/usr/lib/libsubstitute.dylib"])),
            ("foreign_image", SignalsTests.environment(images: ["/private/var/mobile/Containers/Data/X/Evil.dylib"])),
        ]
        for (indicator, environment) in cases {
            let o = try observe("dyld_injection", environment)
            XCTAssertEqual(o.state, .detected, indicator)
            XCTAssertTrue(o.detail["indicators"]!.split(separator: ",").contains(Substring(indicator)), indicator)
        }
        // an image under /var/jb is both a hook image and foreign
        let both = try observe("dyld_injection", SignalsTests.environment(images: ["/var/jb/usr/lib/libsubstitute.dylib"]))
        XCTAssertEqual(both.detail["indicators"], "hook_image,foreign_image")
    }

    func testSystemDeveloperAndOwnBundleImagesAreNotForeign() throws {
        let images = ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit",
                      "/Developer/usr/lib/libMainThreadChecker.dylib", Self.app + "/App", Self.app + "/Frameworks/Sentomaru.framework/Sentomaru",
                      "/private/preboot/Cryptexes/OS/System/Library/Foo.dylib"]
        let o = try observe("dyld_injection", SignalsTests.environment(images: images))
        XCTAssertEqual(o.state, .notDetected)
    }

    func testAPrefixOfTheBundleNameIsNotTheBundle() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: [Self.app + "Evil/x.dylib"]))
        XCTAssertEqual(o.detail["indicators"], "foreign_image")
    }

    func testAnUnreadableSourceMakesTheResultUnknownWithItsCode() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(dyldInsert: nil, bundlePath: nil))
        XCTAssertEqual(o.state, .unknown)
        XCTAssertEqual(o.detail, ["indicators": "none", "partial": "dyld_insert,bundle_path"])
        let found = try observe("dyld_injection", SignalsTests.environment(dyldInsert: true, bundlePath: nil))
        XCTAssertEqual(found.state, .detected)
        XCTAssertEqual(found.detail, ["indicators": "insert_env", "partial": "bundle_path"])
    }

    func testDetailNeverCarriesAnImageNameOrPath() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: ["/private/var/x/FridaGadget.dylib"]))
        XCTAssertFalse(o.detail.values.joined().contains("/"))
        XCTAssertFalse(o.detail.values.joined().lowercased().contains("gadget"))
    }

    // MARK: - edge cases (logic only; nothing measured on a device)

    func testHookMarkerMatchIsCaseInsensitive() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: [Self.app + "/Frameworks/FRIDAGadget.DYLIB"]))
        XCTAssertEqual(o.state, .detected)
        XCTAssertTrue(o.detail["indicators"]!.contains("hook_image"))
    }

    func testAnEmptyBundlePathIsPartialNotForeign() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: ["/private/var/x/Other.dylib"], bundlePath: ""))
        XCTAssertEqual(o.state, .unknown)
        XCTAssertEqual(o.detail, ["indicators": "none", "partial": "bundle_path"])
    }

    func testABundlePathWithTrailingSlashStillOwnsItsImages() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: [Self.app + "/Frameworks/X.framework/X"], bundlePath: Self.app + "/"))
        XCTAssertEqual(o.state, .notDetected)
    }

    func testAnEmptyImageNameIsIgnored() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: ["", "/usr/lib/libSystem.B.dylib"]))
        XCTAssertEqual(o.state, .notDetected)
    }

    func testOnlyTheUnreadableSourceIsNamedInPartial() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(dyldInsert: nil))
        XCTAssertEqual(o.state, .unknown)
        XCTAssertEqual(o.detail, ["indicators": "none", "partial": "dyld_insert"])
    }

    func testAForeignImageIsDetectedEvenWhenTheEnvVariableIsUnreadable() throws {
        let o = try observe("dyld_injection", SignalsTests.environment(images: ["/private/var/mobile/Containers/Data/X/Evil.dylib"], dyldInsert: nil))
        XCTAssertEqual(o.state, .detected)
        XCTAssertEqual(o.detail, ["indicators": "foreign_image", "partial": "dyld_insert"])
    }
}
