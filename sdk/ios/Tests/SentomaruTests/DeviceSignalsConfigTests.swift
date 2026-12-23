import XCTest
@testable import Sentomaru

/// `SentomaruDeviceSignals`: the `Info.plist` list of optional signals (logic only; no device, no CLI edit involved).
final class DeviceSignalsConfigTests: XCTestCase {
    func testIdsAreOptionalSignalsTheSdkAlreadyHasAndNoDefaultOne() {
        let known = Set(SignalsCollector.instrumentationCapabilityIds + SignalsCollector.binaryIntegrityCapabilityIds + SignalsCollector.iosRaspCapabilityIds)
        XCTAssertEqual(Set(SentomaruDeviceSignals.ids), known)
        XCTAssertTrue(Set(SentomaruDeviceSignals.ids).isDisjoint(with: SignalsCollector.defaultCapabilityIds))
    }

    func testParseKeepsCatalogOrderWhateverTheListOrder() {
        XCTAssertEqual(SentomaruDeviceSignals.parse(["dyld_injection", "native_instrumentation"]), ["native_instrumentation", "dyld_injection"])
        XCTAssertEqual(SentomaruDeviceSignals.parse(SentomaruDeviceSignals.ids), SentomaruDeviceSignals.ids)
    }

    func testParseAnswersEmptyForAnythingInvalid() {
        let bad: [Any?] = [nil, [String](), "native_instrumentation", ["native_instrumentation,binary_integrity"],
                           ["native_instrumentation", "native_instrumentation"], ["native_instrumentation", "nope"],
                           ["native_instrumentation", 1], [["x"]], 7, ["debug_attached"],
                           ["native_instrumentation", "binary_integrity", "jailbreak_artifacts", "dyld_injection", "x"]]
        for value in bad { XCTAssertEqual(SentomaruDeviceSignals.parse(value), [], "\(String(describing: value))") }
    }

    func testNoKeyOrInvalidKeyMeansNoSelection() {
        XCTAssertNil(SentomaruDeviceSignals.fromInfoDictionary(nil))
        XCTAssertNil(SentomaruDeviceSignals.fromInfoDictionary([:]))
        XCTAssertNil(SentomaruDeviceSignals.fromInfoDictionary([SentomaruDeviceSignals.infoKey: ["nope"]]))
        XCTAssertNil(SentomaruDeviceSignals.fromBundle(Bundle(for: DeviceSignalsConfigTests.self)))
    }

    func testSelectionCollectsOnlyTheNamedOptionalSignalsPlusTheDefaults() throws {
        let selection = try XCTUnwrap(SentomaruDeviceSignals.fromInfoDictionary([SentomaruDeviceSignals.infoKey: ["binary_integrity", "dyld_injection"]]))
        XCTAssertEqual(selection.ids, ["binary_integrity", "dyld_injection"])
        let snapshot = selection.snapshot(collector: SignalsTests.collector(SignalsTests.environment()))
        let got = snapshot.observations.map(\.capabilityId)
        XCTAssertEqual(Set(got), Set(SignalsCollector.defaultCapabilityIds).union(["binary_integrity", "dyld_injection"]))
        XCTAssertFalse(got.contains("native_instrumentation"))
        XCTAssertFalse(got.contains("jailbreak_artifacts"))
        XCTAssertEqual(got.count, Set(got).count)
    }

    func testSelectionOfEveryIdMatchesTheFullOptInSnapshot() throws {
        let selection = try XCTUnwrap(SentomaruDeviceSignals.fromInfoDictionary([SentomaruDeviceSignals.infoKey: SentomaruDeviceSignals.ids]))
        let collector = SignalsTests.collector(SignalsTests.environment())
        let all = collector.snapshot(instrumentation: true, binaryIntegrity: true, iosRasp: true)
        XCTAssertEqual(selection.snapshot(collector: collector).observations.map(\.capabilityId), all.observations.map(\.capabilityId))
    }

    func testObservationsStayClientObserved() throws {
        let selection = try XCTUnwrap(SentomaruDeviceSignals.fromInfoDictionary([SentomaruDeviceSignals.infoKey: ["jailbreak_artifacts"]]))
        let snapshot = selection.snapshot(collector: SignalsTests.collector(SignalsTests.environment()))
        XCTAssertTrue(snapshot.observations.allSatisfy { $0.source == "client_observed" })
    }

    /// w220-21: study policy v2 cites `bundle_integrity`; the Info.plist list cannot name it (the expected values are compiled in), so the app passes them.
    func testBundleIntegrityIsCollectedOnlyWhenTheAppPassesWhatItWasBuiltWith() throws {
        let selection = try XCTUnwrap(SentomaruDeviceSignals.fromInfoDictionary([SentomaruDeviceSignals.infoKey: ["jailbreak_artifacts", "dyld_injection", "native_instrumentation"]]))
        let collector = SignalsTests.collector(SignalsTests.environment())
        XCTAssertFalse(selection.snapshot(collector: collector).observations.map(\.capabilityId).contains("bundle_integrity"))
        let with = selection.snapshot(collector: collector, bundleIntegrity: .init(bundleId: "br.com.exemplo.app", teamId: "ABCDE12345"))
        let got = with.observations.map(\.capabilityId)
        XCTAssertTrue(got.contains("bundle_integrity"))
        XCTAssertEqual(got.count, Set(got).count)
        XCTAssertTrue(Set(["native_instrumentation", "jailbreak_artifacts", "dyld_injection"]).isSubset(of: Set(got)))
        XCTAssertFalse(got.contains("binary_integrity"))
    }
}
