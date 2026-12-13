import XCTest
@testable import Sentomaru

final class ScreenShieldTests: XCTestCase {
    func testValidAndInvalidScreenIds() {
        XCTAssertTrue(ScreenMarkTracker.isValidScreenId("pix"))
        XCTAssertTrue(ScreenMarkTracker.isValidScreenId("checkout_confirm"))
        XCTAssertTrue(ScreenMarkTracker.isValidScreenId(String(repeating: "a", count: 32)))

        for bad in ["", "Pix", "pay-1", "screen 1", "123", String(repeating: "a", count: 33)] {
            XCTAssertFalse(ScreenMarkTracker.isValidScreenId(bad), "should reject \(bad)")
            let tracker = ScreenMarkTracker()
            XCTAssertThrowsError(try tracker.mark(bad)) { error in
                XCTAssertEqual(error as? SentomaruError, .invalidRequest(.PARAMS))
            }
        }
    }

    func testMarkTwiceUnmarkOnceStaysProtectedThenReleases() throws {
        let tracker = ScreenMarkTracker()
        XCTAssertFalse(tracker.isMarked)
        XCTAssertFalse(tracker.isSecureActive)

        XCTAssertTrue(try tracker.mark("pix", secure: true))
        XCTAssertTrue(try tracker.mark("pix", secure: true))
        XCTAssertTrue(tracker.isSecureActive)
        XCTAssertEqual(tracker.activeScreens, ["pix"])

        // Unmarking once after marking twice must keep the screen protected.
        XCTAssertTrue(tracker.unmark("pix"))
        XCTAssertTrue(tracker.isMarked)
        XCTAssertTrue(tracker.isSecureActive)

        // Second unmark releases everything cleanly (never stuck).
        XCTAssertFalse(tracker.unmark("pix"))
        XCTAssertFalse(tracker.isMarked)
        XCTAssertFalse(tracker.isSecureActive)
        XCTAssertTrue(tracker.activeScreens.isEmpty)

        // Extra unmark on an unmarked screen is a safe no-op.
        XCTAssertFalse(tracker.unmark("pix"))
        XCTAssertFalse(tracker.unmark("unknown"))
    }

    func testMixedSecureAndNonSecureScreens() throws {
        let tracker = ScreenMarkTracker()
        XCTAssertFalse(try tracker.mark("cart", secure: false))
        XCTAssertTrue(tracker.isMarked)
        XCTAssertFalse(tracker.isSecureActive)

        XCTAssertTrue(try tracker.mark("pix", secure: true))
        XCTAssertTrue(tracker.isSecureActive)
        XCTAssertEqual(tracker.activeScreens, ["cart", "pix"])

        XCTAssertFalse(tracker.unmark("pix"))
        XCTAssertTrue(tracker.isMarked)
        XCTAssertFalse(tracker.isSecureActive)
        XCTAssertEqual(tracker.activeScreens, ["cart"])

        tracker.reset()
        XCTAssertFalse(tracker.isMarked)
        XCTAssertFalse(tracker.isSecureActive)
    }

    func testSharedScreenShieldDelegatesToTracker() throws {
        let shield = SentomaruScreenShield(tracker: ScreenMarkTracker())
        try shield.markScreen("pix", secure: true)
        XCTAssertTrue(shield.tracker.isSecureActive)
        shield.unmarkScreen("pix")
        XCTAssertFalse(shield.tracker.isSecureActive)
    }
}
