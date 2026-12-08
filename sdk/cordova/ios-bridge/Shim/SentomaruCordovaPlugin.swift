// D-22 (Cordova iOS): the real CDVPlugin subclass. Needs the Cordova pod (`import Cordova`, `CDVPlugin`,
// `CDVInvokedUrlCommand`, `CDVPluginResult`): this file is in no target `../Package.swift` declares, so a
// `swift build`/`swift test` there never compiles it; ../Tests/SentomaruCordovaBridgeTests/SelectorCoverageTests
// instead reads it as TEXT against contracts/sdk/hybrid-bridge-v1.json. No per-method registration file: Cordova's
// `plugin.xml` registers this class once, and the JS action name is the native selector directly.
import Cordova
import SentomaruHybridCore
import SentomaruCordovaBridge

@objc(SentomaruCordovaPlugin)
public class SentomaruCordovaPlugin: CDVPlugin {
    private let bridge = SentomaruHybridBridge()

    /// CDVPluginResult has one initializer per JSON-ish type and none for `Any?`: pick it by the value's dynamic type.
    private static func okResult(_ value: Any?) -> CDVPluginResult {
        switch value {
        case nil: return CDVPluginResult(status: CDVCommandStatus.ok)
        case let v as String: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: v)
        case let v as Bool: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: v)
        case let v as Int: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: v)
        case let v as Double: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: v)
        case let v as [Any]: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: v)
        case let v as [AnyHashable: Any]: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: v)
        default: return CDVPluginResult(status: CDVCommandStatus.ok, messageAs: String(describing: value))
        }
    }

    private func dispatch(_ method: String, _ command: CDVInvokedUrlCommand) {
        let options = SentomaruCordovaReply.options(from: command.arguments)
        let box = CommandBox(plugin: self, command: command)
        bridge.handle(method, options) { reply in
            let result: CDVPluginResult
            switch SentomaruCordovaReply.status(for: reply.kind) {
            case .ok: result = SentomaruCordovaPlugin.okResult(reply.value)
            case .error: result = CDVPluginResult(status: CDVCommandStatus.error, messageAs: reply.code ?? "ChannelError")
            }
            box.plugin.commandDelegate.send(result, callbackId: box.command.callbackId)
        }
    }

    /// CDVInvokedUrlCommand and the plugin are not Sendable; Cordova answers a command from any thread, the box only carries them into the bridge's @Sendable reply.
    private struct CommandBox: @unchecked Sendable { let plugin: SentomaruCordovaPlugin; let command: CDVInvokedUrlCommand }

    /// The text entry (`SentomaruTextBridge`): it turns the contract's canonical Base64 `body` into `Data` and shapes the reply.
    private lazy var text = SentomaruTextBridge(core: bridge)

    /// The entry the JS facade uses (www/bridge.js `fromExec`): ONE action `call` with `[method, args]`, answering `{value}` like the
    /// Android plugin, and `{code, message}` on an error (`sign.body` crosses as canonical Base64 text, so it goes through the text bridge).
    /// The per-method selectors below stay for callers that use them; both end in the same core.
    @objc(call:) func call(_ command: CDVInvokedUrlCommand) {
        guard let method = command.arguments.first as? String, !method.isEmpty else {
            commandDelegate.send(CDVPluginResult(status: CDVCommandStatus.error, messageAs: ["code": "ChannelError", "message": "method missing"]),
                                 callbackId: command.callbackId)
            return
        }
        let args = (command.arguments.count > 1 ? command.arguments[1] as? [String: Any] : nil) ?? [:]
        guard let data = try? JSONSerialization.data(withJSONObject: args, options: []), let json = String(data: data, encoding: .utf8) else {
            commandDelegate.send(CDVPluginResult(status: CDVCommandStatus.error, messageAs: ["code": "InvalidRequest:PARAMS", "message": "args is not JSON"]),
                                 callbackId: command.callbackId)
            return
        }
        let box = CommandBox(plugin: self, command: command)
        text.call(method, argsJSON: json) { reply in
            let object = reply.data(using: .utf8).flatMap { try? JSONSerialization.jsonObject(with: $0, options: []) } as? [String: Any]
            let result: CDVPluginResult
            if let code = object?["code"] as? String {
                result = CDVPluginResult(status: CDVCommandStatus.error, messageAs: ["code": code, "message": (object?["message"] as? String) ?? code])
            } else {
                result = CDVPluginResult(status: CDVCommandStatus.ok, messageAs: ["value": object?["value"] ?? NSNull()])
            }
            box.plugin.commandDelegate.send(result, callbackId: box.command.callbackId)
        }
    }

    @objc(initialize:) func initialize(_ command: CDVInvokedUrlCommand) { dispatch("initialize", command) }
    @objc(state:) func state(_ command: CDVInvokedUrlCommand) { dispatch("state", command) }
    @objc(reenrollmentReason:) func reenrollmentReason(_ command: CDVInvokedUrlCommand) { dispatch("reenrollmentReason", command) }
    @objc(enroll:) func enroll(_ command: CDVInvokedUrlCommand) { dispatch("enroll", command) }
    @objc(rotate:) func rotate(_ command: CDVInvokedUrlCommand) { dispatch("rotate", command) }
    @objc(sign:) func sign(_ command: CDVInvokedUrlCommand) { dispatch("sign", command) }
    @objc(reset:) func reset(_ command: CDVInvokedUrlCommand) { dispatch("reset", command) }
    @objc(collectSignals:) func collectSignals(_ command: CDVInvokedUrlCommand) { dispatch("collectSignals", command) }
    @objc(collectSignalsSnapshot:) func collectSignalsSnapshot(_ command: CDVInvokedUrlCommand) { dispatch("collectSignalsSnapshot", command) }
    @objc(sessionId:) func sessionId(_ command: CDVInvokedUrlCommand) { dispatch("sessionId", command) }
    @objc(renewSession:) func renewSession(_ command: CDVInvokedUrlCommand) { dispatch("renewSession", command) }
    @objc(reattestationDue:) func reattestationDue(_ command: CDVInvokedUrlCommand) { dispatch("reattestationDue", command) }
    @objc(reattestIfDue:) func reattestIfDue(_ command: CDVInvokedUrlCommand) { dispatch("reattestIfDue", command) }
    @objc(reattest:) func reattest(_ command: CDVInvokedUrlCommand) { dispatch("reattest", command) }
    @objc(sealedConfigure:) func sealedConfigure(_ command: CDVInvokedUrlCommand) { dispatch("sealedConfigure", command) }
    @objc(sealedLoad:) func sealedLoad(_ command: CDVInvokedUrlCommand) { dispatch("sealedLoad", command) }
    @objc(sealedString:) func sealedString(_ command: CDVInvokedUrlCommand) { dispatch("sealedString", command) }
    // Plano 44: accepted and ignored by the iOS core (no screen-mark or known-malware detector on iOS).
    @objc(markScreen:) func markScreen(_ command: CDVInvokedUrlCommand) { dispatch("markScreen", command) }
    @objc(unmarkScreen:) func unmarkScreen(_ command: CDVInvokedUrlCommand) { dispatch("unmarkScreen", command) }
    @objc(updateMalwareList:) func updateMalwareList(_ command: CDVInvokedUrlCommand) { dispatch("updateMalwareList", command) }
}
