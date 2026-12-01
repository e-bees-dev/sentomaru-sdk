@preconcurrency import Flutter
import Foundation

/// D-10b: Flutter glue of the iOS side. The channel `sentomaru_flutter` (same name as Android) goes to
/// [SentomaruFlutterBridge]; this class only converts Flutter types and answers on the main thread. D-15c: the EventChannel
/// `sentomaru_flutter/signal_events` carries the iOS signal events (`root_indicated`, `debug_attached`, `emulator_detected`);
/// nothing is built while Dart does not listen.
///
/// Non-interactive: no biometric prompt, no UI, no view controller (the Secure Enclave key is created without
/// user-presence flags, as the Android key has no user authentication).
public final class SentomaruFlutterPlugin: NSObject, FlutterPlugin {
    static let channelName = "sentomaru_flutter"
    static let eventChannelName = "sentomaru_flutter/signal_events"

    let bridge: SentomaruFlutterBridge

    init(bridge: SentomaruFlutterBridge = SentomaruFlutterBridge()) {
        self.bridge = bridge
    }

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: channelName, binaryMessenger: registrar.messenger())
        let plugin = SentomaruFlutterPlugin()
        registrar.addMethodCallDelegate(plugin, channel: channel)
        FlutterEventChannel(name: eventChannelName, binaryMessenger: registrar.messenger())
            .setStreamHandler(SignalEventsStreamHandler(hub: plugin.bridge.eventHub))
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let answer = ResultBox(result)
        bridge.handle(call.method, Self.arguments(call.arguments)) { reply in
            DispatchQueue.main.async { answer.send(reply) }
        }
    }

    public func detachFromEngine(for registrar: FlutterPluginRegistrar) {
        bridge.detach()
    }

    /// The call's map with `FlutterStandardTypedData` (the `sign` body) as `Data`, so the bridge needs no Flutter type.
    static func arguments(_ raw: Any?) -> [String: Any]? {
        guard let map = raw as? [String: Any] else { return nil }
        return map.mapValues { value in (value as? FlutterStandardTypedData)?.data ?? value }
    }

    /// `BridgeReply` as the `FlutterResult` value (`FlutterError` with the Android code and message).
    static func resultValue(_ reply: BridgeReply) -> Any? {
        switch reply.kind {
        case .success: return reply.value
        case .failure: return FlutterError(code: reply.code ?? SentomaruFlutterBridge.channelError,
                                           message: reply.message ?? reply.code, details: reply.details)
        case .notImplemented: return FlutterMethodNotImplemented
        }
    }
}

/// The Flutter side of `SignalEventsHub`: `onListen` starts a subscription, `onCancel` drops it. The sink is called on the main queue.
final class SignalEventsStreamHandler: NSObject, FlutterStreamHandler {
    private let hub: SignalEventsHub

    init(hub: SignalEventsHub) { self.hub = hub }

    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        let sink = EventSinkBox(events)
        hub.listen { sink.send($0) }
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        hub.cancel()
        return nil
    }
}

private final class EventSinkBox: @unchecked Sendable {
    private let sink: FlutterEventSink

    init(_ sink: @escaping FlutterEventSink) { self.sink = sink }

    func send(_ reply: [String: Any]) { sink(reply) }
}

/// The `FlutterResult` block carried to the main queue (it is called there, once).
private final class ResultBox: @unchecked Sendable {
    private let result: FlutterResult

    init(_ result: @escaping FlutterResult) { self.result = result }

    func send(_ reply: BridgeReply) { result(SentomaruFlutterPlugin.resultValue(reply)) }
}
