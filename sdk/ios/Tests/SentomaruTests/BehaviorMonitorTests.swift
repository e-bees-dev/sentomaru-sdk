import Foundation
@testable import Sentomaru
import XCTest

/// F-04e: off by default, aggregates only, nothing kept outside memory, no statistic from a small sample, and the same
/// aggregates as the Android and Flutter monitors on the shared vector `contracts/sdk/behavior-aggregate-vectors-v1.json`.
final class BehaviorMonitorTests: XCTestCase {
    private func fed(_ m: SentomaruBehaviorMonitor, taps: Int, gapMs: Double = 250, pressure: Double? = 0.4, start: Double = 1000) {
        for i in 0...taps { m.record(isDown: true, eventTimeMs: start + Double(i) * gapMs, pressure: pressure) }
    }

    func testOffByDefaultKeepsAndGivesNothing() {
        let m = SentomaruBehaviorMonitor()
        XCTAssertFalse(m.isEnabled)
        fed(m, taps: 30)
        XCTAssertNil(m.snapshot())
        m.enable()
        XCTAssertNil(m.snapshot(), "nothing from the time it was off")
        XCTAssertFalse(SentomaruBehaviorMonitor.shared.isEnabled)
    }

    func testRoboticCadenceGivesZeroDeviationAndZeroPressureVariance() throws {
        let m = SentomaruBehaviorMonitor(); m.enable()
        fed(m, taps: 12)
        let a = try XCTUnwrap(m.snapshot())
        XCTAssertEqual(a.sampleCount, 12)
        XCTAssertEqual(a.interTapMeanMs, 250, accuracy: 1e-9)
        XCTAssertEqual(a.interTapStdDevMs, 0, accuracy: 1e-9)
        XCTAssertEqual(try XCTUnwrap(a.touchPressureVariance), 0, accuracy: 1e-9)
        XCTAssertEqual(a.windowSeconds, 3)
    }

    func testUnderTenIntervalsIsNilAndTheTenthGivesAnAggregate() {
        let m = SentomaruBehaviorMonitor(); m.enable()
        fed(m, taps: SentomaruBehaviorMonitor.minSamples - 1)
        XCTAssertNil(m.snapshot())
        m.record(isDown: true, eventTimeMs: 1000 + 10 * 250, pressure: 0.4)
        XCTAssertNotNil(m.snapshot())
    }

    func testSnapshotForgetsTheWindowAndDisableForgetsEverything() {
        let m = SentomaruBehaviorMonitor(); m.enable()
        fed(m, taps: 12)
        XCTAssertNotNil(m.snapshot())
        XCTAssertNil(m.snapshot())
        fed(m, taps: 12)
        m.disable(); m.enable()
        XCTAssertNil(m.snapshot())
    }

    func testOnlyDownEventsCountAndTimeGoingBackwardsResets() throws {
        let m = SentomaruBehaviorMonitor(); m.enable()
        for i in 0...12 {
            m.record(isDown: true, eventTimeMs: 1000 + Double(i) * 250, pressure: 0.4)
            m.record(isDown: false, eventTimeMs: 1100 + Double(i) * 250, pressure: 0.4)
        }
        XCTAssertEqual(try XCTUnwrap(m.snapshot()).sampleCount, 12)
        fed(m, taps: 6); m.record(isDown: true, eventTimeMs: 5, pressure: 0.4)
        XCTAssertNil(m.snapshot())
        m.record(isDown: true, eventTimeMs: .nan, pressure: 0.4) // a broken clock reading costs only that touch
    }

    func testNoForceMeansNoPressureMemberNeverZero() throws {
        let m = SentomaruBehaviorMonitor(); m.enable()
        fed(m, taps: 12, pressure: nil)
        let a = try XCTUnwrap(m.snapshot())
        XCTAssertNil(a.touchPressureVariance)
        XCTAssertFalse(a.toJson().contains("touchPressureVariance"))
        fed(m, taps: 12, pressure: .nan)
        XCTAssertNil(try XCTUnwrap(m.snapshot()).touchPressureVariance, "a non-finite force is not a force")
        fed(m, taps: 12)
        m.record(isDown: true, eventTimeMs: 1000 + 12 * 250 + 250, pressure: nil)
        XCTAssertNil(try XCTUnwrap(m.snapshot()).touchPressureVariance, "one touch without force drops the member")
    }

    func testJsonHasOnlyAggregatesNoTimeNoRawValue() throws {
        let m = SentomaruBehaviorMonitor(); m.enable()
        fed(m, taps: 12, start: 987_654_321)
        let json = try XCTUnwrap(m.snapshot()).toJson()
        XCTAssertEqual(json, "{\"sampleCount\":12,\"windowSeconds\":3,\"interTapMeanMs\":250,\"interTapStdDevMs\":0,\"touchPressureVariance\":0}")
        XCTAssertFalse(json.contains("987654321"))
        XCTAssertFalse(json.lowercased().contains("injected"))
        let one = SentomaruBehaviorAggregate(sampleCount: 11, windowSeconds: 4, interTapMeanMs: 347.2727, interTapStdDevMs: 140.9765, touchPressureVariance: 0.009314)
        XCTAssertEqual(one.toJson(), "{\"sampleCount\":11,\"windowSeconds\":4,\"interTapMeanMs\":347.3,\"interTapStdDevMs\":141,\"touchPressureVariance\":0.0093}")
    }

    func testSharedVectorsGiveTheSameAggregates() throws {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("contracts/sdk/behavior-aggregate-vectors-v1.json")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("behavior vectors are not part of this tree") }
        let v = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let constants = try XCTUnwrap(v["constants"] as? [String: Double])
        XCTAssertEqual(constants["minSamples"], Double(SentomaruBehaviorMonitor.minSamples))
        XCTAssertEqual(constants["maxSamples"], Double(SentomaruBehaviorMonitor.maxSamples))
        XCTAssertEqual(constants["windowMs"], SentomaruBehaviorMonitor.windowMs)
        XCTAssertEqual(constants["gapResetMs"], SentomaruBehaviorMonitor.gapResetMs)
        let cases = try XCTUnwrap(v["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 9)
        for c in cases {
            let name = try XCTUnwrap(c["name"] as? String)
            let m = SentomaruBehaviorMonitor(); m.enable()
            for t in try XCTUnwrap(c["touches"] as? [[String: Any]]) {
                m.record(isDown: true, eventTimeMs: try XCTUnwrap(t["tMs"] as? Double), pressure: t["pressure"] as? Double)
            }
            let got = m.snapshot()
            guard let want = c["expected"] as? [String: Any] else { XCTAssertNil(got, name); continue }
            let a = try XCTUnwrap(got, name)
            XCTAssertEqual(Double(a.sampleCount), want["sampleCount"] as? Double, name)
            XCTAssertEqual(Double(a.windowSeconds), want["windowSeconds"] as? Double, name)
            for (key, value) in [("interTapMeanMs", a.interTapMeanMs), ("interTapStdDevMs", a.interTapStdDevMs)] {
                let w = try XCTUnwrap(want[key] as? Double)
                XCTAssertEqual(value, w, accuracy: max(1e-9, abs(w) * 1e-6), "\(name) \(key)")
            }
            if let w = want["touchPressureVariance"] as? Double {
                XCTAssertEqual(try XCTUnwrap(a.touchPressureVariance, name), w, accuracy: max(1e-9, abs(w) * 1e-6), name)
            } else {
                XCTAssertNil(a.touchPressureVariance, name)
            }
        }
    }

    func testTheSourceHasNoDiskLogOrNetwork() throws {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("sdk/ios/Sources/Sentomaru/BehaviorMonitor.swift")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("sources are not part of this tree") }
        let src = try String(contentsOf: url, encoding: .utf8)
        for forbidden in ["UserDefaults", "FileManager", "URLSession", "NSLog", "print(", "os_log", "Logger(", "Keychain", "CoreLocation"] {
            XCTAssertFalse(src.contains(forbidden), forbidden)
        }
        XCTAssertFalse(src.contains("injectedInputDetected"))
        XCTAssertFalse(src.contains("accessibilityAutomationActive"))
    }
}
