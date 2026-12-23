import XCTest
@testable import Sentomaru

/// Signal events of the four iOS opt-in ids (the iOS counterpart of the Android D-15a events). Logic only: nothing ran on a device.
final class SignalEventsTests: XCTestCase {
    private func obs(_ id: String, _ state: SignalState, _ detail: [String: String]) -> SignalObservation {
        SignalObservation(id, state, at: Date(timeIntervalSince1970: 0), detail: detail)
    }
    private func snap(_ o: SignalObservation...) -> SignalsSnapshot {
        SignalsSnapshot(catalogVersion: SignalsSnapshot.catalogVersion, collectedAt: Date(timeIntervalSince1970: 0), durationMs: 0, observations: o)
    }
    private func collect(_ events: SentomaruSignalEvents, _ block: () -> Void) -> [SentomaruSignalEvent] {
        let queue = DispatchQueue(label: "events-test")
        let box = Box()
        events.addListener(queue: queue) { box.append($0) }
        block()
        return queue.sync { box.items }
    }
    private final class Box: @unchecked Sendable {
        private let lock = NSLock(); private var list: [SentomaruSignalEvent] = []
        func append(_ e: SentomaruSignalEvent) { lock.lock(); list.append(e); lock.unlock() }
        var items: [SentomaruSignalEvent] { lock.lock(); defer { lock.unlock() }; return list }
    }

    func testFirstObservationAndEachChangeEmitOneEventAndRepeatsDoNot() {
        let events = SentomaruSignalEvents()
        let got = collect(events) {
            events.observe(snap(obs("dyld_injection", .notDetected, ["indicators": "none"])))
            events.observe(snap(obs("dyld_injection", .notDetected, ["indicators": "none"])))
            events.observe(snap(obs("dyld_injection", .detected, ["indicators": "insert_env,hook_image"])))
        }
        XCTAssertEqual(got.map(\.state), [.notDetected, .detected])
        XCTAssertEqual(got.map(\.sequence), [1, 2])
        XCTAssertEqual(got[1].reasonCodes, ["insert_env", "hook_image"])
        XCTAssertEqual(got[1].type, "dyld_injection")
        XCTAssertEqual(got[1].catalogVersion, SignalsSnapshot.catalogVersion)
    }

    func testOnlyTheSevenCoveredIdsEmit() {
        let events = SentomaruSignalEvents()
        let got = collect(events) {
            events.observe(snap(obs("os_version", .detected, ["release": "18.1.0"]), obs("app_signing_digest", .detected, [:]),
                                obs("binary_integrity", .detected, ["indicators": "profile_embedded"])))
        }
        XCTAssertEqual(got.map(\.capabilityId), ["binary_integrity"])
    }

    func testTheBaselineIdsTurnTrueMembersIntoFixedCodes() {
        let events = SentomaruSignalEvents()
        let got = collect(events) {
            events.observe(snap(
                obs("root_indicated", .detected, ["jb_path": "true", "sandbox_write": "false", "hooking_library": "true"]),
                obs("debug_attached", .detected, ["debugger_connected": "true"]),
                obs("emulator_detected", .detected, ["matched_indicators": "simulator"])))
        }
        XCTAssertEqual(got.map(\.type), ["root_indicated", "debug_attached", "emulator_detected"])
        XCTAssertEqual(got[0].reasonCodes, ["jb_path", "hooking_library"])
        XCTAssertEqual(got[1].reasonCodes, ["debugger_connected"])
        XCTAssertEqual(got[2].reasonCodes, [])
    }

    func testTheBaselineIdsNeverCarryTheReasonTextAndAnUnrunCheckIsPartial() {
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("root_indicated", ["reason": "simulator"]), ["partial"])
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("emulator_detected", ["reason": "not_ios_device"]), ["partial"])
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("debug_attached", [:]), ["partial"])
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("root_indicated", ["jb_path": "false", "sandbox_write": "false", "hooking_library": "false"]), [])
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("root_indicated", ["jb_path": "true", "/var/jb": "true"]), ["jb_path"])
    }

    func testPartialIsACodeAndUnknownNamesNoValue() {
        let events = SentomaruSignalEvents()
        let got = collect(events) {
            events.observe(snap(obs("native_instrumentation", .unknown, ["indicators": "none", "partial": "bundle_path,/private/secret"])))
        }
        XCTAssertEqual(got.first?.reasonCodes, ["partial"])
        XCTAssertFalse("\(got)".contains("secret"))
    }

    func testReasonCodesAreFilteredByTheAllowlistAndDeduplicated() {
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("jailbreak_artifacts", ["indicators": "rootless_path,rootless_path,/var/jb,evil"]), ["rootless_path"])
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("unknown_id", ["indicators": "x"]), [])
        XCTAssertEqual(SentomaruSignalEvents.reasonCodes("binary_integrity", ["indicators": "none"]), [])
    }

    func testEveryTypeHasAVocabularyOfFixedLowercaseCodes() {
        XCTAssertEqual(Set(SentomaruSignalEvents.eventTypes.keys), Set(SentomaruSignalEvents.eventReasonCodes.keys))
        XCTAssertEqual(Set(SentomaruSignalEvents.eventTypes.keys), Set(["native_instrumentation", "binary_integrity", "jailbreak_artifacts", "dyld_injection",
                                                                              "native_hook_indicated", "root_indicated", "debug_attached",
                                                                              "emulator_detected"]))
        for codes in SentomaruSignalEvents.eventReasonCodes.values {
            for c in codes { XCTAssertNotNil(c.range(of: "^[a-z_]+$", options: .regularExpression), c) }
        }
    }

    func testTheIndicatorOrdersOfTheDetectorsAreAllInTheVocabulary() {
        let c = SentomaruSignalEvents.eventReasonCodes
        XCTAssertTrue(c["native_instrumentation"]!.isSuperset(of: SignalsCollector.instrumentationIndicatorOrder))
        XCTAssertTrue(c["binary_integrity"]!.isSuperset(of: SignalsCollector.binaryIntegrityIndicatorOrder))
        XCTAssertTrue(c["jailbreak_artifacts"]!.isSuperset(of: SignalsCollector.jailbreakArtifactOrder))
        XCTAssertTrue(c["dyld_injection"]!.isSuperset(of: SignalsCollector.dyldInjectionOrder))
        XCTAssertTrue(c["native_hook_indicated"]!.isSuperset(of: SignalsCollector.nativeHookIndicatorOrder))
    }

    func testACollectorWithEventsFeedsThemFromItsOwnSnapshot() {
        var collector = SignalsTests.collector(SignalsTests.environment(paths: ["/var/jb"]))
        let events = SentomaruSignalEvents()
        collector.events = events
        let got = collect(events) { _ = collector.snapshot(iosRasp: true); _ = collector.snapshot(iosRasp: true) }
        // The baseline ids come first in the snapshot; a second identical snapshot adds nothing.
        XCTAssertEqual(got.map(\.capabilityId), ["debug_attached", "emulator_detected", "root_indicated", "jailbreak_artifacts", "dyld_injection"])
        let artifacts = got.first { $0.capabilityId == "jailbreak_artifacts" }
        XCTAssertEqual(artifacts?.state, .detected)
        XCTAssertEqual(artifacts?.reasonCodes, ["rootless_path"])
    }

    func testACollectorWithoutEventsIsUnchanged() {
        let collector = SignalsTests.collector(SignalsTests.environment())
        XCTAssertNil(collector.events)
        XCTAssertEqual(collector.snapshot(iosRasp: true).observations.count, 8)
    }
}
