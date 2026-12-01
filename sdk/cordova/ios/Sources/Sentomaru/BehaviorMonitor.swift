import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// What `SentomaruBehaviorMonitor.snapshot()` gives the app: the aggregates of the Fraud request member `behaviorSignals`
/// (Fraud API contract, `BehaviorIntelSignals`). Computed on the device; no touch, time stamp or coordinate is in it.
public struct SentomaruBehaviorAggregate: Sendable, Equatable {
    public let sampleCount: Int
    public let windowSeconds: Int
    public let interTapMeanMs: Double
    public let interTapStdDevMs: Double
    /// nil when the device reports no touch force: the member is then left out, never sent as zero (a constant zero would
    /// read as synthetic pressure on the server, and most iPhones report no force).
    public let touchPressureVariance: Double?

    /// `{"sampleCount":..,"windowSeconds":..,"interTapMeanMs":..,"interTapStdDevMs":..,"touchPressureVariance":..}` for the
    /// app's backend; `touchPressureVariance` is omitted when [touchPressureVariance] is nil.
    public func toJson() -> String {
        var json = "{\"sampleCount\":\(sampleCount),\"windowSeconds\":\(windowSeconds),\"interTapMeanMs\":\(Self.num(interTapMeanMs, 1))," +
            "\"interTapStdDevMs\":\(Self.num(interTapStdDevMs, 1))"
        if let variance = touchPressureVariance { json += ",\"touchPressureVariance\":\(Self.num(variance, 4))" }
        return json + "}"
    }

    private static func num(_ value: Double, _ decimals: Int) -> String {
        var scale = 1.0
        for _ in 0..<decimals { scale *= 10 }
        let rounded = (value * scale).rounded(.toNearestOrEven) / scale
        if rounded == rounded.rounded() { return String(Int64(rounded)) }
        var text = String(format: "%.\(decimals)f", rounded)
        while text.hasSuffix("0") { text.removeLast() }
        return text
    }
}

/// F-04e (D-PR1 released by the owner on 17/11/2026): cadence and pressure aggregates of the touches on the screens the app
/// marks, OFF by default and observe-only. The Swift twin of the Android `BehaviorMonitor`; same constants, same window rules,
/// same shared vector (`behavior-aggregate-vectors-v1.json`).
///
/// - **Opt-in:** `isEnabled` is false until the app calls `enable()`. While off, `onTouchesBegan` returns at once and nothing is kept.
/// - **Marked screens only:** the app calls `onTouchesBegan` from the `touchesBegan` (or `sendEvent`) of each screen it
///   marks (login, payment); the SDK installs no global hook and no gesture recognizer.
/// - **Kept, in memory only:** for each touch-down the time gap to the previous one and its force, in two fixed rings of
///   `maxSamples`; no coordinate, no touch object, no text, no id. Nothing goes to disk, log or network, and the SDK sends
///   nothing: `snapshot()` hands the aggregates to the app, which decides whether its backend forwards them.
/// - **Window:** at most `windowMs`; a gap above `gapResetMs` starts a new window (a pause is not cadence).
/// - **Small samples:** fewer than `minSamples` intervals give nil, never a statistic (the server ignores < 10 too).
/// - **Force:** only when the device reports one (`maximumPossibleForce > 0`); otherwise the pressure member is left out.
/// - **Not collected:** injected input and accessibility automation (assistive technology produces the same marks).
public final class SentomaruBehaviorMonitor: @unchecked Sendable {
    /// Off until the app enables it.
    public static let shared = SentomaruBehaviorMonitor()
    public static let maxSamples = 64
    /// The server scores only with 10 or more samples (`MinBehaviorSamples`).
    public static let minSamples = 10
    public static let windowMs = 300_000.0
    public static let gapResetMs = 30_000.0

    private let lock = NSLock()
    private var enabled: Bool
    private var gaps: [Double] = []
    private var pressures: [Double?] = []
    private var lastDownMs = -1.0
    private var windowStartMs = -1.0

    public init(enabled: Bool = false) { self.enabled = enabled }

    public var isEnabled: Bool { lock.lock(); defer { lock.unlock() }; return enabled }

    /// Turns the collection on. Called by the app, from its own configuration.
    public func enable() { lock.lock(); enabled = true; lock.unlock() }

    /// Turns it off and forgets everything held.
    public func disable() { lock.lock(); enabled = false; clear(); lock.unlock() }

    #if canImport(UIKit)
    /// Thin wrapper over `record`: the first touch of a set that just began. Never throws.
    public func onTouchesBegan(_ touches: Set<UITouch>) {
        guard isEnabled, let touch = touches.first(where: { $0.phase == .began }) else { return }
        let force: Double? = touch.maximumPossibleForce > 0 ? Double(touch.force / touch.maximumPossibleForce) : nil
        record(isDown: true, eventTimeMs: touch.timestamp * 1000, pressure: force)
    }
    #endif

    /// `eventTimeMs` is a monotonic clock in milliseconds; `pressure` is nil when the platform reports none.
    func record(isDown: Bool, eventTimeMs: Double, pressure: Double?) {
        guard isDown, eventTimeMs.isFinite else { return }
        lock.lock(); defer { lock.unlock() }
        guard enabled else { return }
        if lastDownMs >= 0 && (eventTimeMs < lastDownMs || eventTimeMs - lastDownMs > Self.gapResetMs) { clear() }
        if lastDownMs >= 0 && eventTimeMs - windowStartMs > Self.windowMs { clear() }
        if lastDownMs >= 0 {
            gaps.append(eventTimeMs - lastDownMs)
            pressures.append(pressure.flatMap { $0.isFinite ? $0 : nil })
            if gaps.count > Self.maxSamples { gaps.removeFirst(); pressures.removeFirst() }
        } else {
            windowStartMs = eventTimeMs
        }
        lastDownMs = eventTimeMs
    }

    /// The aggregates of the window that ends now, then forgets it; nil while disabled or under `minSamples` intervals.
    public func snapshot() -> SentomaruBehaviorAggregate? {
        lock.lock(); defer { lock.unlock() }
        guard enabled, gaps.count >= Self.minSamples else { return nil }
        let n = gaps.count
        let g = gaps
        let allPressures = pressures.compactMap { $0 }
        let p: [Double]? = allPressures.count == n ? allPressures : nil
        let windowMs = lastDownMs - windowStartMs
        clear()
        let mean = g.reduce(0, +) / Double(n)
        let seconds = min(300, max(1, Int((windowMs / 1000).rounded(.up))))
        return SentomaruBehaviorAggregate(
            sampleCount: n, windowSeconds: seconds, interTapMeanMs: mean, interTapStdDevMs: Self.variance(g, mean).squareRoot(),
            touchPressureVariance: p.map { Self.variance($0, $0.reduce(0, +) / Double(n)) })
    }

    private func clear() { gaps.removeAll(keepingCapacity: true); pressures.removeAll(keepingCapacity: true); lastDownMs = -1; windowStartMs = -1 }

    private static func variance(_ v: [Double], _ mean: Double) -> Double { v.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(v.count) }
}
