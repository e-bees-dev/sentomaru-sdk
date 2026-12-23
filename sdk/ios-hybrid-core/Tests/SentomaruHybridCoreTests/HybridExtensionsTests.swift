import CryptoKit
import Foundation
@testable import SentomaruHybridCore
import Sentomaru
import XCTest

// w221-4 (#833, #840): the contract's `androidExtensions` on the iOS core of React Native, Capacitor and Cordova
// (transaction signature with the protected confirmation screen, the summaries without an amount, the offline chain) and the
// opt-in geo header through `sign`. Every call goes through `SentomaruTextBridge`, the entry the JavaScript facades reach, so the
// bytes cross as canonical Base64 as they do in an app. Host test (`swift test` on the Mac): software transaction keys, a fake
// confirmation screen, the fake server of HybridBridgeTests; no Secure Enclave, no system prompt, no device.
//
// Shared vectors: contracts/api/operation-summary-v1-vector.json, contracts/sdk/offline-proof-chain-v1-vectors.json and
// contracts/sdk/location-signature-v1-vectors.json.

/// Test-only transaction key (the production one needs the Secure Enclave and the system prompt).
final class SoftwareTransactionKeys: TransactionKeys, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: P256.Signing.PrivateKey] = [:]
    var failure: TransactionError?
    func exists(_ alias: String) throws -> Bool { lock.scoped { keys[alias] != nil } }
    func generate(_ alias: String, biometricOnly: Bool) throws -> Data {
        lock.scoped {
            let key = P256.Signing.PrivateKey()
            keys[alias] = key
            return key.publicKey.derRepresentation
        }
    }
    func promote(_ staged: String, to alias: String) throws {
        try lock.scoped {
            guard let key = keys[staged] else { throw TransactionError.notEnrolled }
            keys[alias] = key
            keys[staged] = nil
        }
    }
    func sign(_ alias: String, _ bytes: Data, reason: String) throws -> Data {
        try lock.scoped {
            if let failure { throw failure }
            guard let key = keys[alias] else { throw TransactionError.notEnrolled }
            return try key.signature(for: bytes).rawRepresentation
        }
    }
    func delete(_ alias: String) throws { lock.scoped { keys[alias] = nil } }
}

/// What the protected screen was asked to show, and what the person "answered".
final class FakeConfirmation: TransactionConfirming, OperationSummaryConfirming, @unchecked Sendable {
    private let lock = NSLock()
    let outcome: ConfirmationOutcome
    let texts: ConfirmationTexts
    private(set) var payment: TransactionSummary?
    private(set) var operation: OperationSummary?

    init(outcome: ConfirmationOutcome, texts: ConfirmationTexts) {
        self.outcome = outcome
        self.texts = texts
    }

    func confirm(_ summary: TransactionSummary) async -> ConfirmationOutcome {
        lock.scoped { payment = summary }
        return outcome
    }

    func confirm(_ summary: OperationSummary) async -> ConfirmationOutcome {
        lock.scoped { operation = summary }
        return outcome
    }
}

final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?
    init(_ initial: T? = nil) { value = initial }
    func get() -> T? { lock.scoped { value } }
    func set(_ newValue: T?) { lock.scoped { value = newValue } }
}

final class MemoryOfflineStore: OfflineStateStore, @unchecked Sendable {
    private let lock = NSLock()
    private var blobs: [String: Data] = [:]
    func read(_ alias: String) throws -> Data? { lock.scoped { blobs[alias] } }
    func write(_ alias: String, _ data: Data) throws { lock.scoped { blobs[alias] = data } }
    func delete(_ alias: String) throws { lock.scoped { blobs[alias] = nil } }
}

final class HybridExtensionsTests: XCTestCase {
    private let keys = SoftwareKeys()
    private let store = MemoryStore()
    private let appAttest = FakeAppAttest()
    private let server = FakeServer()
    private let txKeys = SoftwareTransactionKeys()
    /// The outcome the next confirmation screen answers; nil = there is no view controller to present on.
    private let outcome = Box<ConfirmationOutcome>(.confirmed)
    /// The last screen built (nil until a `txConfirmAndSign` reached the presentation).
    private let shown = Box<FakeConfirmation>()

    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent() // Tests/SentomaruHybridCoreTests/file
        .deletingLastPathComponent().deletingLastPathComponent() // ios-hybrid-core, sdk

    private static func vector(_ path: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(contentsOf: repoRoot.appendingPathComponent(path))) as! [String: Any]
    }

    private func textBridge() -> SentomaruTextBridge {
        let keys = keys, store = store, appAttest = appAttest, server = server, txKeys = txKeys, outcome = outcome, shown = shown
        let core = SentomaruHybridBridge(factory: { config in
            let client = SentomaruClient(config: config, keys: keys, store: store, appAttest: appAttest, now: { Date() },
                                         offlineStore: MemoryOfflineStore(), offlineClocks: .live)
            return .init(client: client, enroll: { try await server.enroll($0) }, renew: { try await server.renew($0) })
        }, transactionKeys: { txKeys }, transactionConfirmation: { texts in
            guard let answer = outcome.get() else { return nil }
            let screen = FakeConfirmation(outcome: answer, texts: texts)
            shown.set(screen)
            return screen
        })
        return SentomaruTextBridge(core: core)
    }

    /// `{"value":…}` or `{"code":…}` of one text call, as a map.
    private func call(_ bridge: SentomaruTextBridge, _ method: String, _ args: [String: Any] = [:]) async throws -> [String: Any] {
        let json = String(data: try JSONSerialization.data(withJSONObject: args), encoding: .utf8)!
        let text: String = await withCheckedContinuation { continuation in
            bridge.call(method, argsJSON: json) { continuation.resume(returning: $0) }
        }
        return try JSONSerialization.jsonObject(with: Data(text.utf8), options: [.fragmentsAllowed]) as! [String: Any]
    }

    private func config() -> [String: Any] {
        ["organization": "acme", "app": "shop", "environment": "hml",
         "enrollmentUrl": "https://api.example.test/v1/acme/shop/hml/installations", "allowedHosts": ["api.example.test"],
         "renewalUrl": "https://api.example.test/v1/acme/shop/hml/sessions"]
    }

    private func challenge() -> [String: Any] {
        let random = { Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64EncodedString() }
        return ["challenge": ["id": UUID().uuidString.lowercased(), "token": random(),
                              "expiresAtEpochMs": Int64((Date().timeIntervalSince1970 + 300) * 1000), "attestationChallengeB64": random()]]
    }

    /// Initialized and enrolled; with `txKey`, a committed transaction key too.
    private func enrolled(txKey: Bool = true) async throws -> SentomaruTextBridge {
        let b = textBridge()
        var reply = try await call(b, "initialize", config())
        XCTAssertNil(reply["code"])
        reply = try await call(b, "enroll", challenge())
        XCTAssertNil(reply["code"], "\(reply)")
        if txKey {
            reply = try await call(b, "txKeyCreate", challenge())
            XCTAssertNil(reply["code"], "\(reply)")
            reply = try await call(b, "txKeyCommit")
            XCTAssertNil(reply["code"], "\(reply)")
        }
        return b
    }

    private static let operationId = "0123456789abcdef-op"

    // MARK: - Transaction key

    func testBeforeInitializeAndBeforeEnrollmentIsNotInitialized() async throws {
        let b = textBridge()
        for method in ["txIsEnrolled", "txKeyCreate", "txSign", "offlineSeal"] {
            let reply = try await call(b, method)
            XCTAssertEqual(reply["code"] as? String, "NotInitialized", method)
        }
        _ = try await call(b, "initialize", config())
        let reply = try await call(b, "txIsEnrolled") // no installation yet: no alias to hang the key on
        XCTAssertEqual(reply["code"] as? String, "NotInitialized")
    }

    func testKeyCreateIsStagedUntilCommitAndSignsWithABase64Body() async throws {
        let b = try await enrolled(txKey: false)
        var reply = try await call(b, "txIsEnrolled")
        XCTAssertEqual(reply["value"] as? Bool, false)
        // The JS facade sends `challenge` and `strongBox` (Android); iOS ignores both and replies the staged key's SPKI as Base64.
        reply = try await call(b, "txKeyCreate", challenge().merging(["strongBox": true]) { a, _ in a })
        let spki = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(reply["value"] as? String)))
        XCTAssertEqual(spki.count, 91)
        XCTAssertNoThrow(try P256.Signing.PublicKey(derRepresentation: spki))
        reply = try await call(b, "txIsEnrolled")
        XCTAssertEqual(reply["value"] as? Bool, false) // staged only: the server has not accepted it yet
        reply = try await call(b, "txKeyAbort")
        XCTAssertNil(reply["code"])
        reply = try await call(b, "txKeyCommit") // nothing staged any more
        XCTAssertEqual(reply["code"] as? String, "Transaction:NOT_ENROLLED")
        _ = try await call(b, "txKeyCreate")
        _ = try await call(b, "txKeyCommit")
        reply = try await call(b, "txIsEnrolled")
        XCTAssertEqual(reply["value"] as? Bool, true)

        reply = try await call(b, "txSign", ["operationId": Self.operationId, "body": Data("{\"amount\":10}".utf8).base64EncodedString(),
                                             "reason": "Confirmar", "cancelLabel": "Voltar", "biometricOnly": false])
        let header = try XCTUnwrap(reply["value"] as? String, "\(reply)")
        XCTAssertTrue(TransactionSignature.isHeaderValue(header), header)

        for bad: [String: Any] in [["operationId": Self.operationId], ["operationId": Self.operationId, "body": "AP8Q\n"],
                                   ["operationId": Self.operationId, "body": "", "reason": 5]] {
            reply = try await call(b, "txSign", bad)
            XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS", "\(bad)")
        }
        reply = try await call(b, "txKeyCreate", ["biometricOnly": "yes"])
        XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS")
        reply = try await call(b, "txDiscard")
        XCTAssertNil(reply["code"])
        reply = try await call(b, "txIsEnrolled")
        XCTAssertEqual(reply["value"] as? Bool, false)
    }

    func testTheClosedTransactionCodes() async throws {
        let b = try await enrolled()
        let cases: [(TransactionError, String)] = [
            (.cancelled, "CANCELLED"), (.keyInvalidated, "KEY_INVALIDATED"), (.lockedOut, "LOCKED_OUT"),
            (.noUserAuthentication, "NO_USER_AUTHENTICATION"), (.unavailable, "UNAVAILABLE"), (.signingFailed, "SIGNING_FAILED"),
            (.notEnrolled, "NOT_ENROLLED"), (.invalidSummary, "INVALID_SUMMARY"), (.screenCaptured, "SCREEN_CAPTURED"),
        ]
        for (error, code) in cases {
            txKeys.failure = error
            let reply = try await call(b, "txSign", ["operationId": Self.operationId, "body": ""])
            XCTAssertEqual(reply["code"] as? String, "Transaction:" + code)
            XCTAssertNil(reply["value"])
        }
    }

    // MARK: - txConfirmAndSign

    func testPaymentSummaryIsShownWithTheTextsAndMapsTheOutcomes() async throws {
        let b = try await enrolled()
        let summary: [String: Any] = ["amount": "1250.00", "currency": "BRL", "recipientName": "Favorecido Fictício",
                                      "recipientKey": "lab@exemplo.invalid"]
        var reply = try await call(b, "txConfirmAndSign", ["operationId": Self.operationId, "body": "AP8Q", "summary": summary,
                                                           "texts": ["title": "Confirm Pix", "confirm": "Send"]])
        let header = try XCTUnwrap(reply["value"] as? String, "\(reply)")
        XCTAssertTrue(header.hasPrefix("sentomaru-tx-v3."), header)
        XCTAssertEqual(shown.get()?.payment?.amount, "1250.00")
        XCTAssertEqual(shown.get()?.texts.title, "Confirm Pix")
        XCTAssertEqual(shown.get()?.texts.confirm, "Send")

        for (answer, code) in [(ConfirmationOutcome.cancelled, "Transaction:CANCELLED"), (.screenCaptured, "Transaction:SCREEN_CAPTURED")] {
            outcome.set(answer)
            reply = try await call(b, "txConfirmAndSign", ["operationId": Self.operationId, "body": "", "summary": summary])
            XCTAssertEqual(reply["code"] as? String, code)
        }
        // No view controller to present on: nothing shown, nothing signed.
        outcome.set(nil)
        shown.set(nil)
        reply = try await call(b, "txConfirmAndSign", ["operationId": Self.operationId, "body": "", "summary": summary])
        XCTAssertEqual(reply["code"] as? String, "Transaction:UNAVAILABLE")
        XCTAssertNil(shown.get())

        outcome.set(.confirmed)
        for bad: [String: Any] in [
            ["operationId": Self.operationId, "body": ""],
            ["operationId": Self.operationId, "summary": summary],
            ["operationId": Self.operationId, "body": "", "summary": ["amount": "1.00"]],
            ["operationId": Self.operationId, "body": "", "summary": summary, "texts": ["unknownKey": "x"]],
            ["operationId": Self.operationId, "body": "", "summary": summary, "texts": ["title": "   "]],
            ["operationId": Self.operationId, "body": "", "summary": summary, "reason": 123],
        ] {
            reply = try await call(b, "txConfirmAndSign", bad)
            XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS", "\(bad)")
        }
    }

    /// Every profile case of the shared vector: shown as sent, and the v3 header carries the vector's hash of what was shown.
    func testEveryCaseOfTheOperationSummaryVectorIsShownAndSignedOverItsHash() async throws {
        let vector = try Self.vector("contracts/api/operation-summary-v1-vector.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 7)
        let b = try await enrolled()
        for c in cases {
            let name = c["case"] as! String
            shown.set(nil)
            let reply = try await call(b, "txConfirmAndSign", ["operationId": Self.operationId, "body": "e30=", "summary": c["summary"]!])
            let header = try XCTUnwrap(reply["value"] as? String, "\(name): \(reply)")
            XCTAssertTrue(header.hasPrefix("sentomaru-tx-v3."), name)
            let hash = Data(stride(from: 0, to: (c["hashHex"] as! String).count, by: 2).map { i -> UInt8 in
                let hex = c["hashHex"] as! String
                let start = hex.index(hex.startIndex, offsetBy: i)
                return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
            })
            XCTAssertEqual(String(header.split(separator: ".")[3]), TransactionSignature.base64URL(hash), name)
            XCTAssertNotNil(shown.get()?.operation, name)
        }
    }

    /// Every refused summary of the shared vector: refused before the screen; a missing required member is a malformed call.
    func testEveryRefusedSummaryOfTheVectorIsRefusedBeforeAnythingIsShown() async throws {
        let vector = try Self.vector("contracts/api/operation-summary-v1-vector.json")
        let refused = try XCTUnwrap(vector["refusedSummaries"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(refused.count, 20)
        let malformed: Set<String> = ["kind ausente (é a forma do v1, não desta)", "assunto ausente"]
        let b = try await enrolled()
        for c in refused {
            let name = c["case"] as! String
            shown.set(nil)
            let reply = try await call(b, "txConfirmAndSign", ["operationId": Self.operationId, "body": "", "summary": c["summary"]!])
            XCTAssertEqual(reply["code"] as? String, malformed.contains(name) ? "InvalidRequest:PARAMS" : "Transaction:INVALID_SUMMARY", name)
            XCTAssertNil(shown.get()?.operation, name)
            XCTAssertNil(shown.get()?.payment, name)
        }
    }

    func testTheProfileCaptionsAreTheLayersOwn() async throws {
        let b = try await enrolled()
        var reply = try await call(b, "txConfirmAndSign", [
            "operationId": Self.operationId, "body": "",
            "summary": ["kind": "pix_key_change", "keyType": "CPF", "newKey": "12345678909", "holderName": "Titular Fictício"],
            "texts": ["pixKeyTitle": "Confirm the new PIX key", "keyTypeLabels": ["EVP": "Random key", "NOPE": "ignored"]],
        ])
        XCTAssertNotNil(reply["value"], "\(reply)")
        XCTAssertEqual(shown.get()?.texts.pixKeyTitle, "Confirm the new PIX key")
        XCTAssertEqual(shown.get()?.texts.keyTypeLabels[.evp], "Random key")
        reply = try await call(b, "txConfirmAndSign", [
            "operationId": Self.operationId, "body": "",
            "summary": ["kind": "operation_approval", "action": "demand_completion", "subject": "Demanda 4821"],
            "texts": ["actionLabels": ["demand_completion": "Complete request"]],
        ])
        XCTAssertNotNil(reply["value"], "\(reply)")
        XCTAssertEqual(shown.get()?.texts.actionLabels, ["demand_completion": "Complete request"])
    }

    // MARK: - Offline chain

    // The synthetic D-26 seed (bytes 0x01..0x20, base64url), built at run time so the secret scan sees no credential-shaped literal.
    private static let chainSeed = Data((1...32).map { UInt8($0) }).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    private static let permit = """
    {"permitId":"6f1c0000-0000-4000-8000-00000000d026","chainSeed":"\(chainSeed)",\
    "issuedAt":"2026-01-01T00:00:00Z","validUntil":"2099-01-01T00:00:00Z","maxItems":2,"driftToleranceSeconds":120}
    """

    func testOfflineSealAndReconcileBodyWithBase64Bytes() async throws {
        let b = try await enrolled(txKey: false)
        let digest = Data(SHA256.hash(data: Data("payload".utf8))).base64EncodedString()
        var seals: [[String: Any]] = []
        for _ in 0..<2 {
            let reply = try await call(b, "offlineSeal", ["permit": Self.permit, "operationDigest": digest])
            seals.append(try XCTUnwrap(reply["value"] as? [String: Any], "\(reply)"))
        }
        XCTAssertEqual(seals.map { $0["seq"] as? Int }, [0, 1])
        XCTAssertEqual(seals[1]["prevHash"] as? String, seals[0]["hash"] as? String)
        var reply = try await call(b, "offlineSeal", ["permit": Self.permit, "operationDigest": digest])
        XCTAssertEqual(reply["code"] as? String, "Offline:CHAIN_FULL")
        reply = try await call(b, "offlineSeal", ["permit": Self.permit, "operationDigest": Data(count: 5).base64EncodedString()])
        XCTAssertEqual(reply["code"] as? String, "Offline:INVALID_DIGEST")
        reply = try await call(b, "offlineSeal", ["permit": "{}", "operationDigest": digest])
        XCTAssertEqual(reply["code"] as? String, "Offline:PERMIT_INVALID")
        reply = try await call(b, "offlineSeal", ["permit": Self.permit, "operationDigest": "not base64"])
        XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS")
        reply = try await call(b, "offlineSeal", ["permit": Self.permit])
        XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS")

        reply = try await call(b, "offlineReconcileBody", ["permit": Self.permit, "seals": seals])
        let body = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(reply["value"] as? String, "\(reply)")))
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual(object["permitId"] as? String, "6f1c0000-0000-4000-8000-00000000d026")
        XCTAssertEqual((object["items"] as? [[String: Any]])?.count, 2)
        reply = try await call(b, "offlineReconcileBody", ["permit": Self.permit, "seals": [["seq": 0]]])
        XCTAssertEqual(reply["code"] as? String, "InvalidRequest:PARAMS")
    }

    func testOfflineSealNeedsAnInstallation() async throws {
        let b = textBridge()
        _ = try await call(b, "initialize", config())
        let reply = try await call(b, "offlineSeal", ["permit": Self.permit, "operationDigest": Data(count: 32).base64EncodedString()])
        XCTAssertEqual(reply["code"] as? String, "NotEnrolled")
    }

    /// The seals of the shared vector go back into the reconciliation body unchanged (the layer's maps are Android's).
    func testTheOfflineVectorSealsRoundTripIntoTheReconciliationBody() async throws {
        let vector = try Self.vector("contracts/sdk/offline-proof-chain-v1-vectors.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 5)
        let fields = ["seq", "bootCount", "elapsedRealtimeNanos", "wallClockMillis", "operationDigest", "prevHash", "hash", "signature"]
        let b = try await enrolled(txKey: false)
        for c in cases {
            let items = try XCTUnwrap(c["items"] as? [[String: Any]]).map { $0.filter { fields.contains($0.key) } }
            let permit: [String: Any] = ["permitId": vector["permitId"]!, "chainSeed": vector["chainSeed"]!, "issuedAt": vector["issuedAt"]!,
                                         "validUntil": vector["validUntil"]!, "maxItems": 100,
                                         "driftToleranceSeconds": vector["driftToleranceSeconds"]!]
            let permitText = String(data: try JSONSerialization.data(withJSONObject: permit), encoding: .utf8)!
            for item in items {
                XCTAssertEqual(NSDictionary(dictionary: SentomaruHybridBridge.sealReply(try SentomaruHybridBridge.seal(item))),
                               NSDictionary(dictionary: item), "\(c["id"]!)")
            }
            let reply = try await call(b, "offlineReconcileBody", ["permit": permitText, "seals": items])
            let body = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(reply["value"] as? String, "\(c["id"]!): \(reply)")))
            let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: body) as? [String: Any])
            XCTAssertEqual(object["permitId"] as? String, vector["permitId"] as? String)
            XCTAssertEqual((object["items"] as? [[String: Any]]).map { $0.map(NSDictionary.init(dictionary:)) },
                           items.map(NSDictionary.init(dictionary:)), "\(c["id"]!)")
        }
    }

    // MARK: - Geography (opt-in header through `sign`)

    /// The header the JS helper builds (`encodeLocationHeader`) goes in `optional` of `sign`; the core covers it with the
    /// request signature in the vector's component order. The position is the app's; nothing here proves where the user is.
    func testTheLocationHeaderOfTheVectorIsCoveredBySign() async throws {
        let vector = try Self.vector("contracts/sdk/location-signature-v1-vectors.json")
        let signed = try XCTUnwrap((vector["cases"] as? [[String: Any]])?.first { $0["name"] as? String == "signed" })
        let headers = try XCTUnwrap(signed["headers"] as? [String: String])
        let location = try XCTUnwrap(headers["x-sentomaru-location"])
        let expected = try XCTUnwrap(headers["Signature-Input"]).components(separatedBy: ")").first!

        let b = try await enrolled(txKey: false)
        var reply = try await call(b, "sign", ["method": "POST", "targetUri": "https://api.example.test/v1/acme/shop/hml/evaluations",
                                               "operation": "pay", "body": vector["bodyBase64"]!,
                                               "optional": ["x-sentomaru-location": location]])
        let out = try XCTUnwrap(reply["value"] as? [String: String], "\(reply)")
        XCTAssertEqual(out["x-sentomaru-location"], location)
        XCTAssertEqual(try XCTUnwrap(out["signature-input"]).components(separatedBy: ")").first, expected)

        reply = try await call(b, "sign", ["method": "POST", "targetUri": "https://api.example.test/v1/acme/shop/hml/evaluations",
                                           "operation": "pay", "optional": ["x-sentomaru-elsewhere": location]])
        XCTAssertEqual(reply["code"] as? String, "InvalidRequest:HEADER_NAME")
    }
}
