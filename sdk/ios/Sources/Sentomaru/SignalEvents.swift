import Foundation

/// An INFORMATIVE event about one signal the app itself collected (the iOS counterpart of the Android D-15a event, for the five
/// iOS opt-in RASP ids and the three baseline ids `root_indicated`, `debug_attached` and `emulator_detected`). Not a verdict: it says nothing about whether the app or the device is safe, and a process the attacker
/// controls can suppress or invent it. The decision stays with the server.
///
/// Every field is from a closed vocabulary: `type` and `reasonCodes` from `SentomaruSignalEvents.eventTypes` and
/// `eventReasonCodes`, versions from the SDK. No wall-clock time, no detail text, no path, image name, identifier or key id.
public struct SentomaruSignalEvent: Sendable, Equatable {
    public let type: String
    public let capabilityId: String
    public let capabilityVersion: String
    public let state: SignalState
    public let reasonCodes: [String]
    public let catalogVersion: String
    /// A local counter of the `SentomaruSignalEvents` that emitted the event.
    public let sequence: Int
}

/// Signal events, opt-in: set `SignalsCollector.events` (or feed snapshots to `observe`); nothing is emitted otherwise.
///
/// It keeps in memory the last state of each covered capability and emits one event on the first observation and on each change of
/// state. No collection of its own, no thread or timer, nothing on disk and nothing sent anywhere. A handler runs on the queue
/// it was registered with. There is deliberately no "is compromised", score or summary.
public final class SentomaruSignalEvents: @unchecked Sendable {
    /// The closed `type` per capability. Only the five iOS opt-in RASP ids and the three baseline ids emit events.
    public static let eventTypes: [String: String] = [
        "root_indicated": "root_indicated",
        "debug_attached": "debug_attached",
        "emulator_detected": "emulator_detected",
        "native_instrumentation": "native_instrumentation",
        "binary_integrity": "binary_integrity",
        "jailbreak_artifacts": "jailbreak_artifacts",
        "dyld_injection": "dyld_injection",
        "native_hook_indicated": "native_hook", // the Android type (w220-19, catalog 1.25.0)
    ]

    /// The closed reason codes per capability: the fixed indicator codes of each detector, plus `partial`. Anything else in a
    /// detail is dropped.
    public static let eventReasonCodes: [String: Set<String>] = [
        // The baseline ids report booleans, not an `indicators` list: a true member becomes its fixed code (see `reasonCodes`).
        "root_indicated": ["jb_path", "sandbox_write", "hooking_library", "partial"],
        "debug_attached": ["debugger_connected", "partial"],
        "emulator_detected": ["partial"],
        "native_instrumentation": ["tracer_attached", "frida_map", "hook_map", "dyld_insert", "frida_port", "partial"],
        "binary_integrity": ["signature_missing", "resources_missing", "decrypted_binary", "profile_embedded", "partial"],
        "jailbreak_artifacts": ["package_manager", "remote_shell", "rootful_path", "rootless_path", "sandbox_write", "partial"],
        "dyld_injection": ["insert_env", "hook_image", "foreign_image", "partial"],
        "native_hook_indicated": ["inline_trampoline", "symbol_rebound", "objc_swizzle", "partial"],
    ]

    private struct Registration { let queue: DispatchQueue; let handler: @Sendable (SentomaruSignalEvent) -> Void }

    private let lock = NSLock()
    private var lastState: [String: SignalState] = [:]
    private var sequence = 0
    private var registrations: [Registration] = []

    public init() {}

    /// Registers `handler`; its events run on `queue`.
    public func addListener(queue: DispatchQueue, _ handler: @escaping @Sendable (SentomaruSignalEvent) -> Void) {
        lock.lock(); defer { lock.unlock() }
        registrations.append(Registration(queue: queue, handler: handler))
    }

    /// Turns one collected snapshot into events (first observation and state changes only) and delivers them.
    public func observe(_ snapshot: SignalsSnapshot) {
        var events: [SentomaruSignalEvent] = []
        var targets: [Registration] = []
        lock.lock()
        for o in snapshot.observations {
            guard let type = Self.eventTypes[o.capabilityId] else { continue }
            if lastState.updateValue(o.state, forKey: o.capabilityId) == o.state { continue }
            sequence += 1
            events.append(SentomaruSignalEvent(type: type, capabilityId: o.capabilityId, capabilityVersion: o.version, state: o.state,
                                               reasonCodes: Self.reasonCodes(o.capabilityId, o.detail),
                                               catalogVersion: snapshot.catalogVersion, sequence: sequence))
        }
        targets = registrations
        lock.unlock()
        for event in events { for r in targets { r.queue.async { r.handler(event) } } }
    }

    private static let booleanDetailIds: Set<String> = ["root_indicated", "debug_attached", "emulator_detected"]
    private static let booleanOrder = ["jb_path", "sandbox_write", "hooking_library", "debugger_connected"]
    private static func detailOrder(_ code: String) -> Int { booleanOrder.firstIndex(of: code) ?? booleanOrder.count }

    /// The codes of a detail, filtered by the capability's allowlist and kept in the detail's order.
    static func reasonCodes(_ capabilityId: String, _ detail: [String: String]) -> [String] {
        guard let allowed = eventReasonCodes[capabilityId] else { return [] }
        if booleanDetailIds.contains(capabilityId) {
            // A `reason` (simulator, not an iOS device) or an `.error` state carry no indicator: the run did not happen.
            var codes = allowed.filter { $0 != "partial" && detail[$0] == "true" }.sorted { detailOrder($0) < detailOrder($1) }
            if detail["reason"] != nil || detail.isEmpty { codes.append("partial") }
            return codes
        }
        var raw = (detail["indicators"] ?? "").split(separator: ",").map(String.init).filter { $0 != "none" }
        if detail["partial"] != nil { raw.append("partial") }
        var seen = Set<String>()
        return raw.filter { allowed.contains($0) && seen.insert($0).inserted }
    }
}
