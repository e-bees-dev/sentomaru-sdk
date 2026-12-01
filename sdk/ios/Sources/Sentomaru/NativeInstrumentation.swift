import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// D-19 (catalog 1.16.0, consultive, opt-in): signs of dynamic instrumentation in this process, from public APIs only.
/// Same id, version, `detail.indicators` vocabulary and states as the Android `NativeInstrumentationDetector`.
///
/// | indicator | iOS source | counts when |
/// |---|---|---|
/// | `tracer_attached` | `P_TRACED` by `sysctl` | a tracer is attached (also true under a legitimate debugger, Xcode included) |
/// | `frida_map` | names of the images dyld loaded | an image name carries `frida-agent`, `frida-gadget` or `fridagadget` |
/// | `hook_map` | the same list | an image name carries a hook framework marker (Substrate, Substitute, libhooker, ElleKit, TweakInject...) |
/// | `dyld_insert` | environment | `DYLD_INSERT_LIBRARIES` is set |
/// | `frida_port` | a local TCP connection to 27042 | the connection is accepted |
///
/// `DETECTED` when any indicator appears; `UNKNOWN` (`detail.partial`) when none appeared and a check did not run;
/// `NOT_DETECTED` only when all five ran and found nothing; `UNKNOWN` `partial=not_ios_device` on the simulator and
/// anywhere that is not an iPhone or iPad (the simulator process sees the Mac's images and environment). `detail`
/// carries fixed codes only, never an image name, path, pid or address. Declared by the app and evadable: a renamed
/// gadget, a different port, a hook on the readers, or a trampoline in memory already mapped is not seen.
extension SignalsCollector {
    /// Order of `detail.indicators` (the Android order).
    static let instrumentationIndicatorOrder = ["tracer_attached", "frida_map", "hook_map", "dyld_insert", "frida_port"]
    /// Lowercase fragments of an image name that identify a Frida agent or gadget (`frida` alone would match unrelated libraries).
    static let fridaImageMarkers = ["frida-agent", "frida-gadget", "fridagadget"]
    /// Lowercase fragments of a hook framework image (the Frida ones are not repeated here).
    static let hookFrameworkImageMarkers = [
        "mobilesubstrate", "substrateloader", "substrateinserter", "libsubstitute", "libhooker", "tweakinject", "cynject",
        "libellekit", "ellekit", "systemhook", "sslkillswitch",
    ]

    func nativeInstrumentation() -> SignalObservation {
        let at = now()
        guard environment.runtime == .device else {
            return SignalObservation("native_instrumentation", .unknown, at: at,
                                     detail: ["indicators": "none", "partial": "not_ios_device"])
        }
        var found = Set<String>()
        var partial: [String] = []
        if let traced = try? environment.isTraced() {
            if traced { found.insert("tracer_attached") }
        } else {
            partial.append("tracer_pid")
        }
        let images = environment.loadedImages().map { $0.lowercased() }
        if images.contains(where: { image in Self.fridaImageMarkers.contains { image.contains($0) } }) { found.insert("frida_map") }
        if images.contains(where: { image in Self.hookFrameworkImageMarkers.contains { image.contains($0) } }) { found.insert("hook_map") }
        if let inserted = environment.dyldInsertSet() {
            if inserted { found.insert("dyld_insert") }
        } else {
            partial.append("dyld_insert")
        }
        if let open = environment.fridaPortOpen() {
            if open { found.insert("frida_port") }
        } else {
            partial.append("frida_port")
        }
        let indicators = Self.instrumentationIndicatorOrder.filter(found.contains)
        var detail = ["indicators": indicators.isEmpty ? "none" : indicators.joined(separator: ",")]
        if !partial.isEmpty { detail["partial"] = partial.joined(separator: ",") }
        let state: SignalState = !indicators.isEmpty ? .detected : (partial.isEmpty ? .notDetected : .unknown)
        return SignalObservation("native_instrumentation", state, at: at, detail: detail)
    }
}

/// The live readers of `native_instrumentation` (kept apart from `SignalsEnvironment` so tests never open a socket).
enum NativeInstrumentationProbe {
    static let fridaPort: UInt16 = 27042
    /// Ceiling of the local connection, as on Android (15 ms).
    static let connectTimeoutMs: Int32 = 15

    @Sendable static func liveDyldInsertSet() -> Bool? {
        getenv("DYLD_INSERT_LIBRARIES") != nil
    }

    /// One non-blocking connect to 127.0.0.1:27042: accepted = true; refused = false (nothing listens, a complete answer);
    /// anything else (no socket, timeout, other error) = nil.
    @Sendable static func liveFridaPortOpen() -> Bool? { portOpen(fridaPort) }

    /// `liveFridaPortOpen` for any local port (tests use an ephemeral one).
    static func portOpen(_ port: UInt16) -> Bool? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return nil }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if result == 0 { return true }
        switch errno {
        case ECONNREFUSED: return false
        case EINPROGRESS:
            var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&poller, 1, connectTimeoutMs) == 1 else { return nil }
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 else { return nil }
            if error == 0 { return true }
            return error == ECONNREFUSED ? false : nil
        default: return nil
        }
    }
}
