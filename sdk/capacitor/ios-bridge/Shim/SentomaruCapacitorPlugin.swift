// D-22 (Capacitor iOS): the real CAPPlugin subclass. Needs the Capacitor pod (`import Capacitor`, `CAPPlugin`,
// `CAPPluginCall`): this file is in no target `../Package.swift` declares, so a `swift build`/`swift test` there
// never compiles it; ../Tests/SentomaruCapacitorBridgeTests/SelectorCoverageTests instead reads it as TEXT against
// contracts/sdk/hybrid-bridge-v1.json. Every method here is this one line: read `call.options`, call the bridge,
// shape the reply with SentomaruCapacitorReply (`../Sources/SentomaruCapacitorBridge`), done.
import Capacitor
import SentomaruHybridCore
import SentomaruCapacitorBridge

/// CAPPluginCall is not Sendable, but Capacitor resolves and rejects a call from any thread; the box only carries it into the bridge's @Sendable replies.
private struct CallBox: @unchecked Sendable { let call: CAPPluginCall }

@objc(SentomaruCapacitorPlugin)
public class SentomaruCapacitorPlugin: CAPPlugin {
    private let hybrid = SentomaruHybridBridge() // not `bridge`: CAPPlugin already has a `bridge` property

    private func dispatch(_ method: String, _ call: CAPPluginCall) {
        let box = CallBox(call: call)
        hybrid.handle(method, call.options as? [String: Any], resolve: { box.call.resolve(SentomaruCapacitorReply.data($0)) },
                       reject: { code, message in box.call.reject(message ?? code, code) })
    }

    /// The text entry (`SentomaruTextBridge`): it turns the contract's canonical Base64 `body` into `Data` and shapes the reply.
    private lazy var text = SentomaruTextBridge(core: hybrid)

    /// The entry the JS facade uses (src/native.ts): ONE `call({method, args})` that resolves `{value}`, exactly like the Android plugin.
    /// `sign.body` crosses as canonical Base64 text (contract), so the call goes through the text bridge, not straight to `hybrid`.
    /// The per-method selectors below stay for callers that use them; both end in the same core.
    @objc func call(_ call: CAPPluginCall) {
        guard let method = call.getString("method") else { call.reject("method missing", "ChannelError"); return }
        let args = call.getObject("args") ?? [:]
        guard let data = try? JSONSerialization.data(withJSONObject: args, options: []), let json = String(data: data, encoding: .utf8) else {
            call.reject("args is not JSON", "InvalidRequest:PARAMS"); return
        }
        let box = CallBox(call: call)
        text.call(method, argsJSON: json) { reply in
            let object = reply.data(using: .utf8).flatMap { try? JSONSerialization.jsonObject(with: $0, options: []) } as? [String: Any]
            if let code = object?["code"] as? String {
                box.call.reject((object?["message"] as? String) ?? code, code)
            } else {
                box.call.resolve(["value": object?["value"] ?? NSNull()])
            }
        }
    }

    @objc func initialize(_ call: CAPPluginCall) { dispatch("initialize", call) }
    @objc func state(_ call: CAPPluginCall) { dispatch("state", call) }
    @objc func reenrollmentReason(_ call: CAPPluginCall) { dispatch("reenrollmentReason", call) }
    @objc func enroll(_ call: CAPPluginCall) { dispatch("enroll", call) }
    @objc func rotate(_ call: CAPPluginCall) { dispatch("rotate", call) }
    @objc func sign(_ call: CAPPluginCall) { dispatch("sign", call) }
    @objc func reset(_ call: CAPPluginCall) { dispatch("reset", call) }
    @objc func collectSignals(_ call: CAPPluginCall) { dispatch("collectSignals", call) }
    @objc func collectSignalsSnapshot(_ call: CAPPluginCall) { dispatch("collectSignalsSnapshot", call) }
    @objc func sessionId(_ call: CAPPluginCall) { dispatch("sessionId", call) }
    @objc func renewSession(_ call: CAPPluginCall) { dispatch("renewSession", call) }
    @objc func reattestationDue(_ call: CAPPluginCall) { dispatch("reattestationDue", call) }
    @objc func reattestIfDue(_ call: CAPPluginCall) { dispatch("reattestIfDue", call) }
    @objc func reattest(_ call: CAPPluginCall) { dispatch("reattest", call) }
    @objc func sealedConfigure(_ call: CAPPluginCall) { dispatch("sealedConfigure", call) }
    @objc func sealedLoad(_ call: CAPPluginCall) { dispatch("sealedLoad", call) }
    @objc func sealedString(_ call: CAPPluginCall) { dispatch("sealedString", call) }
    // Plano 44: accepted and ignored by the iOS core (no screen-mark or known-malware detector on iOS).
    @objc func markScreen(_ call: CAPPluginCall) { dispatch("markScreen", call) }
    @objc func unmarkScreen(_ call: CAPPluginCall) { dispatch("unmarkScreen", call) }
    @objc func updateMalwareList(_ call: CAPPluginCall) { dispatch("updateMalwareList", call) }
}
