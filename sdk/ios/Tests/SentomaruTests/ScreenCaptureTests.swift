import Foundation
@testable import Sentomaru
import XCTest
#if canImport(UIKit) && os(iOS)
import UIKit
#endif

/// w220-19 (catalog 1.25.0): `screen_capture` on iOS, scope `MARKED`, the Android contract (`result`, `captures` up to 9,
/// `none`, `no_screens`), fed by `UIApplication.userDidTakeScreenshotNotification` through `ScreenCaptureMonitor`.
/// w221-6 (catalog 1.26.0): scope `ALL` (`captures_other`), opt-in.
final class ScreenCaptureTests: XCTestCase {
    func testWindowCountsOnlyScreenshotsWithAMarkedScreenAndClearsOnRead() throws {
        let tracker = ScreenMarkTracker()
        let monitor = ScreenCaptureMonitor(tracker: tracker)
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false))
        monitor.screenshotTaken() // no marked screen in front: not counted
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false))

        try tracker.mark("pix_confirm")
        monitor.screenshotTaken()
        monitor.screenshotTaken()
        XCTAssertEqual(monitor.drain(), .init(captures: 2, screenSeen: true))
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: true), "still marked: measured, nothing came")

        tracker.unmark("pix_confirm")
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false))
        try tracker.mark("pix_confirm", secure: false) // observation-only marks count too
        tracker.unmark("pix_confirm") // marked and unmarked inside one window: seen
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: true))
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false))
    }

    /// w221-6: scope `ALL` counts the screenshots with no marked screen apart and measures while the app is in front.
    func testScopeAllCountsOtherScreensApartAndClearsOnRead() throws {
        let tracker = ScreenMarkTracker()
        let monitor = ScreenCaptureMonitor(tracker: tracker)
        XCTAssertEqual(monitor.scope, .marked)
        monitor.scope = .all
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false, capturesOther: 0), "never in front: not measured")
        monitor.foregroundChanged(true)
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: true, capturesOther: 0), "in front, nothing came")
        monitor.screenshotTaken()
        try tracker.mark("pix_confirm")
        monitor.screenshotTaken()
        XCTAssertEqual(monitor.drain(), .init(captures: 1, screenSeen: true, capturesOther: 1))
        tracker.unmark("pix_confirm")
        monitor.foregroundChanged(false)
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false, capturesOther: 0), "in the background all window")
        monitor.foregroundChanged(true)
        monitor.foregroundChanged(false) // in front for a moment of the window: measured
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: true, capturesOther: 0))
        monitor.screenshotTaken() // the notification itself proves the app was in front
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: true, capturesOther: 1))

        monitor.scope = .marked // back: the old shape, other screens not counted
        monitor.foregroundChanged(true)
        monitor.screenshotTaken()
        XCTAssertEqual(monitor.drain(), .init(captures: 0, screenSeen: false))
    }

    func testScopeAllObservationAddsCapturesOtherOnly() throws {
        let other = try capture(collector(.device, .init(captures: 0, screenSeen: true, capturesOther: 2)))
        XCTAssertEqual(other.state, .detected)
        XCTAssertEqual(other.detail, ["result": "captured", "captures": "0", "captures_other": "2"])
        XCTAssertEqual(other.version, "1.1.0")
        let both = try capture(collector(.device, .init(captures: 12, screenSeen: true, capturesOther: 30)))
        XCTAssertEqual(both.detail, ["result": "captured", "captures": "9", "captures_other": "9"])
        let none = try capture(collector(.device, .init(captures: 0, screenSeen: true, capturesOther: 0)))
        XCTAssertEqual(none.state, .notDetected); XCTAssertEqual(none.detail, ["result": "none", "captures": "0", "captures_other": "0"])
        let unmeasured = try capture(collector(.device, .init(captures: 0, screenSeen: false, capturesOther: 0)))
        XCTAssertEqual(unmeasured.state, .unknown); XCTAssertEqual(unmeasured.detail, ["result": "no_screens"])
        let json = SignalsTests.collector({ var e = SignalsTests.environment(.device, screens: .init(captured: false, screenCount: 1))
            e.screenCaptures = { .init(captures: 0, screenSeen: true, capturesOther: 1) }; return e }()).snapshot(screen: true).json()
        XCTAssertTrue(json.contains("\"captures_other\":\"1\""))
    }

    func collector(_ runtime: SignalsEnvironment.Runtime, _ window: ScreenCaptureMonitor.Window?) -> SignalsCollector {
        var environment = SignalsTests.environment(runtime, screens: .init(captured: false, screenCount: 1))
        environment.screenCaptures = { window }
        return SignalsTests.collector(environment)
    }

    func capture(_ c: SignalsCollector) throws -> SignalObservation {
        let snapshot = c.snapshot(screen: true)
        XCTAssertEqual(snapshot.observations.suffix(2).map(\.capabilityId), SignalsCollector.screenCapabilityIds)
        return try XCTUnwrap(snapshot.observations.first { $0.capabilityId == "screen_capture" })
    }

    func testObservationFollowsTheAndroidContract() throws {
        let captured = try capture(collector(.device, .init(captures: 3, screenSeen: true)))
        XCTAssertEqual(captured.state, .detected); XCTAssertEqual(captured.detail, ["result": "captured", "captures": "3"])
        XCTAssertEqual(captured.version, "1.1.0")
        let capped = try capture(collector(.device, .init(captures: 42, screenSeen: true)))
        XCTAssertEqual(capped.detail, ["result": "captured", "captures": "9"])
        let none = try capture(collector(.device, .init(captures: 0, screenSeen: true)))
        XCTAssertEqual(none.state, .notDetected); XCTAssertEqual(none.detail, ["result": "none", "captures": "0"])
        let unmeasured = try capture(collector(.device, .init(captures: 0, screenSeen: false)))
        XCTAssertEqual(unmeasured.state, .unknown); XCTAssertEqual(unmeasured.detail, ["result": "no_screens"])
        // the simulator measures (the notification comes there too); without UIKit or off an iPhone/iPad, nothing is measured
        XCTAssertEqual(try capture(collector(.simulator, .init(captures: 1, screenSeen: true))).state, .detected)
        XCTAssertEqual(try capture(collector(.device, nil)).detail, ["result": "no_screens"])
        XCTAssertEqual(try capture(collector(.other, .init(captures: 1, screenSeen: true))).state, .unknown)
    }

    /// The fixture of the catalog entry is what this collector sends for "measured, nothing came".
    func testCatalogFixtureIsTheNoneShape() throws {
        let url = AppAttestVectorTests.repositoryRoot.appendingPathComponent("contracts/sdk/signals-catalog-v1.json")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("repository file absent") }
        let catalog = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let entry = try XCTUnwrap((catalog["capabilities"] as? [[String: Any]])?.first { $0["capabilityId"] as? String == "screen_capture" })
        let fixture = try XCTUnwrap(entry["fixture"] as? [String: Any])
        let none = try capture(collector(.device, .init(captures: 0, screenSeen: true)))
        XCTAssertEqual(fixture["detail"] as? [String: String], none.detail)
        XCTAssertEqual(fixture["state"] as? String, none.state.rawValue)
    }

    #if canImport(UIKit) && os(iOS)
    /// Simulator or device: the real notification reaches the monitor once it started (`markScreen` starts it; the system
    /// posts the same name after a screenshot, here the test posts it). The tracker is driven directly: a test bundle has no
    /// window for the shield's UIKit side.
    func testScreenshotNotificationReachesTheMonitor() throws {
        let shield = SentomaruScreenShield()
        shield.captureMonitor.start()
        shield.captureMonitor.start() // idempotent: one observer, one count per screenshot
        _ = shield.captureMonitor.drain()
        try shield.tracker.mark("pix_confirm", secure: false)
        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertEqual(shield.captureMonitor.drain(), .init(captures: 1, screenSeen: true))
        shield.tracker.unmark("pix_confirm")
        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertEqual(shield.captureMonitor.drain(), .init(captures: 0, screenSeen: false))
    }

    /// w221-6: scope `ALL` listens without any mark and follows the real lifecycle notifications.
    func testScopeAllListensWithoutAMarkAndFollowsTheLifecycle() throws {
        let shield = SentomaruScreenShield()
        shield.captureMonitor.scope = .all
        _ = shield.captureMonitor.drain()
        NotificationCenter.default.post(name: UIApplication.willResignActiveNotification, object: nil)
        _ = shield.captureMonitor.drain()
        XCTAssertEqual(shield.captureMonitor.drain(), .init(captures: 0, screenSeen: false, capturesOther: 0))
        NotificationCenter.default.post(name: UIApplication.didBecomeActiveNotification, object: nil)
        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertEqual(shield.captureMonitor.drain(), .init(captures: 0, screenSeen: true, capturesOther: 1))
    }
    #endif
}
