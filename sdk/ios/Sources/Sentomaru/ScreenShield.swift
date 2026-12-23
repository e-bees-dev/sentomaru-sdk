import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Reference-counted screen mark state for iOS parity with Android `markScreen`/`unmarkScreen` (#710).
///
/// Validates screen identifiers (`[a-z_]{1,32}`), tracks overlapping marks per screen so marking twice and
/// unmarking once neither exposes the screen prematurely nor leaves it stuck, and separates `secure: true`
/// marks from observation-only marks (`secure: false`).
public final class ScreenMarkTracker: @unchecked Sendable {
    private struct Entry {
        var total: Int = 0
        var secure: Int = 0
    }

    private let lock = NSLock()
    private var entries: [String: Entry] = [:]
    private var marks: UInt64 = 0

    public init() {}

    /// Matches the cross-platform screen id contract (`^[a-z_]{1,32}$`).
    public static func isValidScreenId(_ screen: String) -> Bool {
        guard !screen.isEmpty, screen.count <= 32 else { return false }
        for scalar in screen.unicodeScalars {
            let v = scalar.value
            let lower = (v >= 0x61 && v <= 0x7A) // a-z
            if !lower && v != 0x5F { return false } // _
        }
        return true
    }

    /// Marks `screen`. Throws `SentomaruError.invalidRequest(.PARAMS)` when `screen` does not match `[a-z_]{1,32}`.
    /// Returns whether secure presentation is now active across all marked screens.
    @discardableResult
    public func mark(_ screen: String, secure: Bool = true) throws -> Bool {
        guard Self.isValidScreenId(screen) else {
            throw SentomaruError.invalidRequest(.PARAMS)
        }
        lock.lock()
        defer { lock.unlock() }
        var entry = entries[screen] ?? Entry()
        entry.total += 1
        if secure { entry.secure += 1 }
        entries[screen] = entry
        marks &+= 1
        return entries.values.contains { $0.secure > 0 }
    }

    /// Removes one mark for `screen`. Unknown screens are a no-op.
    /// Returns whether secure presentation remains active across all marked screens.
    @discardableResult
    public func unmark(_ screen: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var entry = entries[screen] else {
            return entries.values.contains { $0.secure > 0 }
        }
        entry.total -= 1
        if entry.secure > 0 {
            entry.secure = min(entry.secure - 1, entry.total)
        }
        if entry.total <= 0 {
            entries.removeValue(forKey: screen)
        } else {
            entries[screen] = entry
        }
        return entries.values.contains { $0.secure > 0 }
    }

    /// Clears all active screen marks.
    public func reset() {
        lock.lock()
        entries.removeAll()
        lock.unlock()
    }

    public var isMarked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !entries.isEmpty
    }

    public var isSecureActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return entries.values.contains { $0.secure > 0 }
    }

    public var activeScreens: Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(entries.keys)
    }

    /// How many `mark` calls succeeded so far (wraps): `ScreenCaptureMonitor` tells from it whether a screen was marked
    /// during a collection window, even one unmarked before the read.
    var markCount: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return marks
    }
}

/// iOS host for `markScreen`/`unmarkScreen` (#710).
///
/// iOS does not offer a system-wide screenshot block equivalent to Android `FLAG_SECURE`:
/// - When at least one marked screen has `secure: true`, attaches a reusable secure `UITextField` layer to the
///   active window so screenshots and screen recordings hide the window content while preserving touches,
///   scrolling and keyboard input (including Flutter's single `FlutterView`).
/// - Covers the window with a blank opaque view while the app leaves the foreground so the app-switcher
///   thumbnail stays blank.
/// - Active capture state (`UIScreen.isCaptured`) continues to be reported via the existing `screen_shared`
///   signal when `collectSignals(includeScreen: true)` is called.
/// - Screenshots taken while a marked screen is in front are counted (`captureMonitor`) and reported as `screen_capture`
///   (catalog 1.25.0) in the same screen group.
public final class SentomaruScreenShield: @unchecked Sendable {
    public static let shared = SentomaruScreenShield()

    public let tracker: ScreenMarkTracker
    /// w220-19: screenshots with a marked screen in front (`screen_capture`), started by the first `markScreen`.
    public let captureMonitor: ScreenCaptureMonitor

    #if canImport(UIKit)
    private var secureFields = NSMapTable<UIWindow, UITextField>.weakToStrongObjects()
    private var privacyCovers = NSMapTable<UIWindow, UIView>.weakToStrongObjects()
    private var observersInstalled = false
    private var resignedActive = false
    #endif

    public init(tracker: ScreenMarkTracker = ScreenMarkTracker()) {
        self.tracker = tracker
        captureMonitor = ScreenCaptureMonitor(tracker: tracker)
    }

    public func markScreen(_ screen: String, secure: Bool = true) throws {
        let active = try tracker.mark(screen, secure: secure)
        captureMonitor.start()
        applySecureState(active)
    }

    public func unmarkScreen(_ screen: String) {
        let active = tracker.unmark(screen)
        applySecureState(active)
    }

    public func reset() {
        tracker.reset()
        applySecureState(false)
    }

    private func applySecureState(_ active: Bool) {
        #if canImport(UIKit)
        Task { @MainActor [weak self] in
            self?.syncUIKit(secureActive: active)
        }
        #endif
    }

    #if canImport(UIKit)
    @MainActor
    private func syncUIKit(secureActive: Bool) {
        installLifecycleObserversIfNeeded()
        for window in activeWindows() {
            if secureActive {
                enableSecureLayer(on: window)
                if resignedActive { showPrivacyCover(on: window) }
            } else {
                disableSecureLayer(on: window)
                hidePrivacyCover(on: window)
            }
        }
    }

    @MainActor
    private func installLifecycleObserversIfNeeded() {
        guard !observersInstalled else { return }
        observersInstalled = true
        let center = NotificationCenter.default
        center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.resignedActive = true
                guard self.tracker.isSecureActive else { return }
                for window in self.activeWindows() { self.showPrivacyCover(on: window) }
            }
        }
        center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.resignedActive = false
                for window in self.activeWindows() { self.hidePrivacyCover(on: window) }
            }
        }
    }

    @MainActor
    private func activeWindows() -> [UIWindow] {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .filter { !$0.isHidden }
    }

    @MainActor
    private func enableSecureLayer(on window: UIWindow) {
        if let existing = secureFields.object(forKey: window) {
            if !existing.isSecureTextEntry {
                existing.isSecureTextEntry = true
            }
            return
        }
        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        window.addSubview(field)
        // Reparent window.layer inside the text field's secure sublayer once; subsequent toggles only flip
        // `isSecureTextEntry` when the desired state actually changes so iOS does not reset the secure canvas
        // and Flutter's single view keeps full touch, scroll and keyboard handling.
        if let superlayer = window.layer.superlayer,
           let secureContainer = field.layer.sublayers?.last ?? field.layer.sublayers?.first {
            superlayer.addSublayer(field.layer)
            secureContainer.addSublayer(window.layer)
        }
        secureFields.setObject(field, forKey: window)
    }

    @MainActor
    private func disableSecureLayer(on window: UIWindow) {
        if let existing = secureFields.object(forKey: window), existing.isSecureTextEntry {
            existing.isSecureTextEntry = false
        }
    }

    @MainActor
    private func showPrivacyCover(on window: UIWindow) {
        if let existing = privacyCovers.object(forKey: window) {
            existing.frame = window.bounds
            window.bringSubviewToFront(existing)
            return
        }
        let cover = UIView(frame: window.bounds)
        cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cover.backgroundColor = .systemBackground
        cover.isUserInteractionEnabled = false
        window.addSubview(cover)
        privacyCovers.setObject(cover, forKey: window)
    }

    @MainActor
    private func hidePrivacyCover(on window: UIWindow) {
        privacyCovers.object(forKey: window)?.removeFromSuperview()
        privacyCovers.removeObject(forKey: window)
    }
    #endif
}

extension SentomaruClient {
    /// Marks `screen` (`[a-z_]{1,32}`) while its route is open (#710).
    /// With `secure: true` (default), hides window content in screenshots/screen recordings and blanks the
    /// app-switcher thumbnail on iOS; call `unmarkScreen(_:)` when the route closes.
    public func markScreen(_ screen: String, secure: Bool = true) throws {
        try SentomaruScreenShield.shared.markScreen(screen, secure: secure)
    }

    /// Removes one mark for `screen` (#710).
    public func unmarkScreen(_ screen: String) {
        SentomaruScreenShield.shared.unmarkScreen(screen)
    }

    /// w221-6 (catalog 1.26.0): which screenshots `screen_capture` counts. ``ScreenCaptureScope/marked`` (default) counts
    /// only with a marked screen in front; ``ScreenCaptureScope/all`` also counts any other screen of the app, apart, in
    /// `captures_other`. Turn `all` on only after the privacy review of the scope-all ficha (D20_TELA_FICHA).
    public var screenCaptureScope: ScreenCaptureScope {
        get { SentomaruScreenShield.shared.captureMonitor.scope }
        set { SentomaruScreenShield.shared.captureMonitor.scope = newValue }
    }
}
