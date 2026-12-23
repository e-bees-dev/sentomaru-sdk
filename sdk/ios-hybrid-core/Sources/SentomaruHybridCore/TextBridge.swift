import Foundation

/// D-22d (Unity iOS): the text-only entry over `SentomaruHybridBridge`, the Swift twin of Android's `SentomaruTextBridge`
/// (`sdk/hybrid-core/.../TextBridge.kt`). A caller that can only pass a method name and a JSON object (Unity's
/// `DllImport("__Internal")` through the C exports at the bottom of this file) gets `{"value":…}` or `{"code","message"}`
/// back, in the shape of `contracts/sdk/hybrid-bridge-v1.json`.
///
/// Conversions, and nothing else: `argsJSON` into the `[String: Any]` map `handle` takes; the contract's `bytes` arguments
/// (`body` of `sign`, `txSign` and `txConfirmAndSign`, `operationDigest` of `offlineSeal`) arrive as canonical RFC 4648 section 4
/// Base64 text and become `Data` (a non-canonical text is `InvalidRequest:PARAMS`, as on Android); a `BridgeReply` becomes reply
/// text, a `Data` value (the `txKeyCreate` and `offlineReconcileBody` replies, w221-4) as canonical Base64. A `notImplemented`
/// reply (`scaffoldInfo`) is `Unimplemented`, the code `ResolveReject.swift` uses.
///
/// `callBlocking` waits for the answer, bounded by `timeoutMs`: past it the reply is `{"code":"ChannelError","message":"timeout"}`
/// and an answer that arrives later is dropped (the first settle wins). Callers must not use it from a thread that has to keep
/// running (Unity's script thread): the C# adapter always runs it on a pool thread.
public final class SentomaruTextBridge: @unchecked Sendable {
    public static let defaultTimeoutMs = 35_000

    private let core: SentomaruHybridBridge

    public init(core: SentomaruHybridBridge = SentomaruHybridBridge()) {
        self.core = core
    }

    public func detach() { core.detach() }

    public func call(_ method: String, argsJSON: String, completion: @escaping @Sendable (String) -> Void) {
        let arguments: [String: Any]
        do {
            arguments = try Self.arguments(argsJSON)
        } catch {
            completion(Self.errorReply("InvalidRequest:PARAMS", "argsJson is not a JSON object of the contract's arguments"))
            return
        }
        core.handle(method, arguments) { completion(Self.replyText($0)) }
    }

    public func callBlocking(_ method: String, argsJSON: String, timeoutMs: Int = SentomaruTextBridge.defaultTimeoutMs) -> String {
        let box = ReplyBox()
        call(method, argsJSON: argsJSON) { box.settle($0) }
        return box.wait(timeoutMs: timeoutMs)
    }

    // MARK: conversions

    struct ArgumentsError: Error {}

    /// The arguments the contract types as `bytes` (no method uses one of these names for anything else).
    static let bytesArguments = ["body", "operationDigest"]

    static func arguments(_ argsJSON: String) throws -> [String: Any] {
        guard let data = argsJSON.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] else { throw ArgumentsError() }
        var out = raw
        for key in bytesArguments {
            guard let value = raw[key], !(value is NSNull) else { continue }
            guard let text = value as? String, let bytes = canonicalBase64(text) else { throw ArgumentsError() }
            out[key] = bytes
        }
        return out
    }

    /// The bytes of canonical Base64 (standard alphabet, padding, no whitespace, no stray trailing bits), or nil.
    static func canonicalBase64(_ text: String) -> Data? {
        guard let bytes = Data(base64Encoded: text), bytes.base64EncodedString() == text else { return nil }
        return bytes
    }

    static func replyText(_ reply: BridgeReply) -> String {
        switch reply.kind {
        case .success:
            let value: Any = (reply.value as? Data).map { $0.base64EncodedString() } ?? reply.value ?? NSNull()
            let wrapped: [String: Any] = ["value": value]
            guard JSONSerialization.isValidJSONObject(wrapped),
                  let data = try? JSONSerialization.data(withJSONObject: wrapped, options: [.sortedKeys]),
                  let text = String(data: data, encoding: .utf8) else {
                return errorReply(SentomaruHybridBridge.channelError, "reply is not representable as JSON")
            }
            return text
        case .failure:
            return errorReply(reply.code ?? SentomaruHybridBridge.channelError, reply.message)
        case .notImplemented:
            return errorReply(SentomaruHybridBridge.unimplemented, nil)
        }
    }

    static func errorReply(_ code: String, _ message: String?) -> String {
        let object: [String: Any] = ["code": code, "message": message ?? code]
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data()
        return String(data: data, encoding: .utf8) ?? "{\"code\":\"ChannelError\"}"
    }
}

/// First settle wins; later ones are dropped.
private final class ReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var reply: String?

    func settle(_ text: String) {
        lock.lock(); defer { lock.unlock() }
        guard reply == nil else { return }
        reply = text
        semaphore.signal()
    }

    func wait(timeoutMs: Int) -> String {
        let outcome = semaphore.wait(timeout: .now() + .milliseconds(max(timeoutMs, 0)))
        lock.lock(); defer { lock.unlock() }
        if outcome == .timedOut, reply == nil {
            reply = SentomaruTextBridge.errorReply(SentomaruHybridBridge.channelError, "timeout")
        }
        return reply ?? SentomaruTextBridge.errorReply(SentomaruHybridBridge.channelError, "timeout")
    }
}

// MARK: C exports for Unity's DllImport("__Internal") (IL2CPP, iOS)

private let sharedTextBridge = SentomaruTextBridge()

/// `const char* sentomaru_call(const char* method, const char* argsJson, int timeoutMs)`: blocking, returns a heap copy of
/// the reply text that the caller releases with `sentomaru_free`. NULL arguments are a `ChannelError` reply, not a crash.
@_cdecl("sentomaru_call")
public func sentomaru_call(_ method: UnsafePointer<CChar>?, _ argsJson: UnsafePointer<CChar>?, _ timeoutMs: Int32) -> UnsafeMutablePointer<CChar>? {
    let reply: String
    if let method, let argsJson {
        reply = sharedTextBridge.callBlocking(String(cString: method), argsJSON: String(cString: argsJson),
                                              timeoutMs: timeoutMs > 0 ? Int(timeoutMs) : SentomaruTextBridge.defaultTimeoutMs)
    } else {
        reply = SentomaruTextBridge.errorReply(SentomaruHybridBridge.channelError, "null argument")
    }
    return strdup(reply)
}

@_cdecl("sentomaru_free")
public func sentomaru_free(_ pointer: UnsafeMutablePointer<CChar>?) {
    free(pointer)
}
