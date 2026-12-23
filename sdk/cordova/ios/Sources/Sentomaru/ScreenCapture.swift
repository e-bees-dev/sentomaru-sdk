import Foundation
#if canImport(UIKit) && os(iOS)
import UIKit
#endif

/// w220-19 (catalog 1.25.0, consultive, opt-in): the iOS side of `screen_capture`, scope `MARKED`, the same contract as the
/// Android `ScreenCaptureDetector`. iOS tells the app after a screenshot (`UIApplication.userDidTakeScreenshotNotification`,
/// public, no image, no permission); the count keeps only the screenshots that came while a screen marked with
/// `markScreen` (``ScreenMarkTracker``, `secure` or not) was in front.
///
/// One collection window is the time since the previous read, which clears it:
/// - `result=captured` (`DETECTED`, `captures` capped at 9): at least one screenshot with a marked screen in front;
/// - `result=none` (`NOT_DETECTED`, `captures=0`): a screen was marked in the window and no screenshot came;
/// - `result=no_screens` (`UNKNOWN`): no screen was marked in the window, so nothing was measured.
///
/// Not seen: a screenshot while the app is in the background (the notification never comes), a continuous recording (that is
/// `screen_shared`), a photo of the screen with another camera, and a screenshot with no marked screen in front. A
/// `secure` mark still blanks the window in the image (`SentomaruScreenShield`); the count is the same. The notification
/// arrives after the image is taken: a screen unmarked in between is not counted.
///
/// w221-6 (catalog 1.26.0, capability 1.1.0): scope `ALL`, opt-in (``ScreenCaptureScope/all``), the Android
/// `CaptureScope.ALL` contract. A screenshot with no marked screen in front is counted apart in `captures_other` (0..9, only in
/// this scope); `captures` keeps counting the marked screens; `result=none` needs the app in the foreground at some point of
/// the window (the screenshot notification only comes then) or a marked screen. It observes screens the approved ficha did not
/// cover: the app turns it on only after the privacy review of the scope-all ficha (D20_TELA_FICHA).
public final class ScreenCaptureMonitor: @unchecked Sendable {
    /// What one read takes: the count and whether a marked screen was in front at some point of the window. In scope `ALL`,
    /// `capturesOther` counts the screenshots with no marked screen in front (nil in scope `MARKED`) and `screenSeen` is also
    /// true when the app was in the foreground.
    struct Window: Equatable {
        let captures: Int
        let screenSeen: Bool
        var capturesOther: Int? = nil
    }

    static let maxReported = 9

    private let lock = NSLock()
    private let tracker: ScreenMarkTracker
    private var captures = 0
    private var seen = false
    private var lastMarkCount: UInt64 = 0
    private var observer: NSObjectProtocol?
    private var scopeValue: ScreenCaptureScope = .marked
    private var capturesOther = 0
    private var foreground = false
    private var foregroundSeen = false
    private var lifecycleObservers: [NSObjectProtocol] = []

    public init(tracker: ScreenMarkTracker) {
        self.tracker = tracker
    }

    /// The scope of the count (default ``ScreenCaptureScope/marked``). Setting ``ScreenCaptureScope/all`` starts listening
    /// at once (no `markScreen` needed) and follows the app's foreground state; the change applies from the next window.
    public var scope: ScreenCaptureScope {
        get { lock.withLock { scopeValue } }
        set {
            lock.withLock {
                scopeValue = newValue
                capturesOther = 0
            }
            if newValue == .all {
                start()
                startForegroundTracking()
            }
        }
    }

    /// Starts listening to the screenshot notification (idempotent; `SentomaruScreenShield.markScreen` calls it).
    public func start() {
        #if canImport(UIKit) && os(iOS)
        lock.lock()
        defer { lock.unlock() }
        guard observer == nil else { return }
        observer = NotificationCenter.default.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: nil
        ) { [weak self] _ in self?.screenshotTaken() }
        #endif
    }

    /// One screenshot notification: counted with a marked screen in front; in scope `ALL`, any other one counts apart.
    func screenshotTaken() {
        let marked = tracker.isMarked
        lock.withLock {
            if marked {
                captures += 1
                seen = true
            } else if scopeValue == .all {
                capturesOther += 1
                foregroundSeen = true // the notification only comes with the app in front
            }
        }
    }

    /// The app's foreground state (scope `ALL`): `didBecomeActive` / `willResignActive`, or the state read at the start.
    func foregroundChanged(_ active: Bool) {
        lock.withLock {
            foreground = active
            if active { foregroundSeen = true }
        }
    }

    private func startForegroundTracking() {
        #if canImport(UIKit) && os(iOS)
        lock.lock()
        defer { lock.unlock() }
        guard lifecycleObservers.isEmpty else { return }
        let center = NotificationCenter.default
        lifecycleObservers = [
            center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in
                self?.foregroundChanged(true)
            },
            center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: nil) { [weak self] _ in
                self?.foregroundChanged(false)
            },
        ]
        Task { @MainActor [weak self] in
            // Only inside an app: a logic-test bundle has no UIApplication instance to read.
            guard Bundle.main.bundlePath.hasSuffix(".app") else { return }
            self?.foregroundChanged(UIApplication.shared.applicationState == .active)
        }
        #endif
    }

    /// The window since the previous read, and a new one. A screen marked during the window, or still marked now, counts as
    /// seen.
    func drain() -> Window {
        let marked = tracker.isMarked
        let marks = tracker.markCount
        return lock.withLock {
            var window = Window(captures: captures, screenSeen: seen || marked || marks != lastMarkCount)
            if scopeValue == .all {
                window = Window(captures: captures, screenSeen: window.screenSeen || foreground || foregroundSeen,
                                capturesOther: capturesOther)
            }
            captures = 0
            capturesOther = 0
            seen = false
            foregroundSeen = false
            lastMarkCount = marks
            return window
        }
    }
}

/// w221-6: which screenshots `screen_capture` counts on iOS, as the Android `CaptureScope`.
public enum ScreenCaptureScope: String, Sendable {
    /// Only with a screen marked by `markScreen` in front (the default, the approved ficha).
    case marked
    /// Also any other screen of the app, counted apart in `captures_other`. Needs the privacy review of the scope-all ficha
    /// (D20_TELA_FICHA) before an app turns it on.
    case all
}

extension SignalsCollector {
    func screenCapture() -> SignalObservation {
        let at = now()
        guard environment.runtime != .other, let window = environment.screenCaptures() else {
            return SignalObservation("screen_capture", .unknown, at: at, detail: ["result": "no_screens"])
        }
        var counts = ["captures": String(min(window.captures, ScreenCaptureMonitor.maxReported))]
        if let other = window.capturesOther { counts["captures_other"] = String(min(other, ScreenCaptureMonitor.maxReported)) }
        if window.captures > 0 || (window.capturesOther ?? 0) > 0 {
            return SignalObservation("screen_capture", .detected, at: at, detail: counts.merging(["result": "captured"]) { a, _ in a })
        }
        if window.screenSeen {
            return SignalObservation("screen_capture", .notDetected, at: at, detail: counts.merging(["result": "none"]) { a, _ in a })
        }
        return SignalObservation("screen_capture", .unknown, at: at, detail: ["result": "no_screens"])
    }
}
