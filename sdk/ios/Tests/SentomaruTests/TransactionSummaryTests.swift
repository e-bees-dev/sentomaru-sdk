import CryptoKit
import XCTest
@testable import Sentomaru

/// Plan 44 F4 (iOS, client side): the canonical summary and the v3 bytes against the fixed vector
/// contracts/api/transaction-keys-v3-vector.json (the one the server's C# tests read), and `confirmAndSign` with a software key
/// and a scripted confirmation screen (no Secure Enclave, no prompt and no UIKit on the Mac host). The device proof is a
/// separate, owner-run step on an iPhone.
final class TransactionSummaryTests: XCTestCase {
    private typealias Keys = TransactionSigningTests.SoftwareKeys
    private let operationId = "0123456789abcdef-op"
    private let body = Data(#"{"pix":{"valor":"10.00"}}"#.utf8)
    private let summary = TransactionSummary(amount: "10.00", currency: "BRL", recipientName: "Ana", recipientKey: "ana@exemplo.invalid")

    final class Scripted: TransactionConfirming, @unchecked Sendable {
        let outcome: ConfirmationOutcome
        var shown: [TransactionSummary] = []
        init(_ outcome: ConfirmationOutcome) { self.outcome = outcome }
        func confirm(_ summary: TransactionSummary) async -> ConfirmationOutcome {
            shown.append(summary)
            return outcome
        }
    }

    private func vector() throws -> [String: Any] {
        let file = try AppAttestVectorTests.repositoryFile("contracts/api/transaction-keys-v3-vector.json")
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: try Data(contentsOf: file)) as? [String: Any])
    }

    private func summary(_ object: Any?) throws -> TransactionSummary {
        let s = try XCTUnwrap(object as? [String: Any])
        return TransactionSummary(amount: try XCTUnwrap(s["amount"] as? String), currency: try XCTUnwrap(s["currency"] as? String),
                                  recipientName: try XCTUnwrap(s["recipientName"] as? String), recipientKey: try XCTUnwrap(s["recipientKey"] as? String),
                                  recipientInstitution: s["recipientInstitution"] as? String)
    }

    private func base64URL(_ value: String) throws -> Data {
        let padded = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - value.count % 4) % 4)
        return try XCTUnwrap(Data(base64Encoded: padded))
    }

    /// S10 on the SDK side: same canonical bytes, hash, signed bytes and header shape as the server.
    func testTheCanonicalSummaryAndTheV3BytesAreTheCrossLanguageVector() throws {
        let v = try vector()
        func text(_ name: String) throws -> String { try XCTUnwrap(v[name] as? String, name) }
        let s = try summary(v["summary"])
        XCTAssertEqual(String(decoding: try XCTUnwrap(s.canonical()), as: UTF8.self), try text("summaryCanonicalUtf8"))
        let hash = try XCTUnwrap(s.hash())
        XCTAssertEqual(hash.map { String(format: "%02x", $0) }.joined(), try text("summaryHashHex"))
        let issuedAt = try XCTUnwrap((v["issuedAt"] as? NSNumber)?.intValue)
        let message = TransactionSignature.message(nonce: try base64URL(try text("nonceBase64Url")), issuedAt: issuedAt,
                                                   operationId: try text("operationId"), body: Data(try text("bodyUtf8").utf8), summaryHash: hash)
        XCTAssertEqual(String(decoding: message, as: UTF8.self), try text("signedBytes"))
        let key = try P256.Signing.PublicKey(derRepresentation: try XCTUnwrap(Data(base64Encoded: try text("publicKeySpkiBase64"))))
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: try base64URL(try text("signatureP1363Base64Url")))
        XCTAssertTrue(key.isValidSignature(signature, for: message))
        // The same signature is not a v2 signature over the same body.
        XCTAssertFalse(key.isValidSignature(signature, for: TransactionSignature.message(nonce: try base64URL(try text("nonceBase64Url")), issuedAt: issuedAt,
                                                                                         operationId: try text("operationId"), body: Data(try text("bodyUtf8").utf8))))
        // The vector keeps the hash in hex and the header as a template (headerTemplate): assembled here from its parts.
        let header = ["sentomaru-tx-v3", try text("nonceBase64Url"), String(issuedAt), TransactionSignature.base64URL(hash),
                      try text("signatureP1363Base64Url")].joined(separator: ".")
        XCTAssertTrue(TransactionSignature.isHeaderValue(header))
        XCTAssertEqual(TransactionSignature.headerValue(nonce: try base64URL(try text("nonceBase64Url")), issuedAt: issuedAt, summaryHash: hash,
                                                        signature: try base64URL(try text("signatureP1363Base64Url"))), header)
    }

    func testADecomposedNameHasTheSameCanonicalForm() throws {
        let v = try vector()
        let expected = try summary(v["summary"]).canonical()
        for same in try XCTUnwrap(v["sameCanonical"] as? [[String: Any]]) {
            XCTAssertEqual(try summary(same["summary"]).canonical(), expected, same["case"] as? String ?? "")
        }
    }

    /// K04: every refused summary of the vector has no canonical form (and so is never shown nor signed).
    func testEveryRefusedSummaryOfTheVectorIsRefused() throws {
        let v = try vector() // outside XCTUnwrap, which would turn the XCTSkip of a missing file into a failure
        for refused in try XCTUnwrap(v["refusedSummaries"] as? [[String: Any]]) {
            XCTAssertNil(try summary(refused["summary"]).canonical(), refused["case"] as? String ?? "")
        }
        XCTAssertNil(TransactionSummary(amount: "1.00", currency: "BRL", recipientName: "a\u{200B}b", recipientKey: "k").canonical()) // format
        XCTAssertNil(TransactionSummary(amount: "1.00", currency: "BRL", recipientName: "a\nb", recipientKey: "k").canonical())       // control
        XCTAssertNotNil(TransactionSummary(amount: "1.00", currency: "BRL", recipientName: "Ana 😀", recipientKey: "k").canonical())
        XCTAssertNotNil(TransactionSummary(amount: "999999999999.99", currency: "BRL", recipientName: "A", recipientKey: "k").canonical())
        XCTAssertNil(TransactionSummary(amount: "1000000000000.00", currency: "BRL", recipientName: "A", recipientKey: "k").canonical())
        XCTAssertNotNil(TransactionSummary(amount: "0.00", currency: "BRL", recipientName: "A", recipientKey: "k").canonical())
    }

    func testConfirmAndSignShowsTheSummaryThenSignsV3OverItsHash() async throws {
        let keys = Keys()
        let signer = TransactionSigner(keys: keys, alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v2, now: { 1_793_000_000 })
        let spki = try signer.stageKey()
        try signer.commitKey()
        let screen = Scripted(.confirmed)
        let header = try await signer.confirmAndSign(operationId: operationId, body: body, summary: summary, confirmation: screen)
        XCTAssertEqual(screen.shown, [summary])
        XCTAssertTrue(TransactionSignature.isHeaderValue(header), header)
        let parts = header.split(separator: ".").map(String.init)
        XCTAssertEqual(parts.count, 5)
        XCTAssertEqual(parts[0], "sentomaru-tx-v3")
        let hash = try XCTUnwrap(summary.hash())
        XCTAssertEqual(parts[3], TransactionSignature.base64URL(hash))
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: try base64URL(parts[4]))
        let publicKey = try P256.Signing.PublicKey(derRepresentation: spki)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: TransactionSignature.message(nonce: Data(repeating: 1, count: 16), issuedAt: 1_793_000_000,
                                                                                              operationId: operationId, body: body, summaryHash: hash)))
        // Another summary is another message.
        let other = try XCTUnwrap(TransactionSummary(amount: "10.00", currency: "BRL", recipientName: "Outra", recipientKey: "ana@exemplo.invalid").hash())
        XCTAssertFalse(publicKey.isValidSignature(signature, for: TransactionSignature.message(nonce: Data(repeating: 1, count: 16), issuedAt: 1_793_000_000,
                                                                                               operationId: operationId, body: body, summaryHash: other)))
    }

    /// The screen shows the NFC form, the one that is hashed.
    func testTheScreenGetsTheNormalizedSummary() async throws {
        let keys = Keys()
        let signer = TransactionSigner(keys: keys, alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v2, now: { 1_793_000_000 })
        _ = try signer.stageKey()
        try signer.commitKey()
        let screen = Scripted(.confirmed)
        let decomposed = TransactionSummary(amount: "10.00", currency: "BRL", recipientName: "Jo\u{0061}\u{0303}o", recipientKey: "k")
        _ = try await signer.confirmAndSign(operationId: operationId, body: body, summary: decomposed, confirmation: screen)
        XCTAssertEqual(screen.shown.first?.recipientName.unicodeScalars.count, 4)
        XCTAssertEqual(screen.shown.first?.recipientName, "João")
    }

    /// K02/K03 on iOS: cancelling and an open capture are recoverable and touch neither the key nor the prompt.
    func testCancelAndCaptureSignNothingAndAnInvalidSummaryShowsNothing() async throws {
        for (outcome, error) in [(ConfirmationOutcome.cancelled, TransactionError.cancelled), (.screenCaptured, .screenCaptured)] {
            let keys = Keys()
            let signer = TransactionSigner(keys: keys, alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v2, now: { 1_793_000_000 })
            _ = try signer.stageKey()
            try signer.commitKey()
            do {
                _ = try await signer.confirmAndSign(operationId: operationId, body: body, summary: summary, confirmation: Scripted(outcome))
                XCTFail("signed after \(outcome)")
            } catch let thrown as TransactionError { XCTAssertEqual(thrown, error) }
            XCTAssertTrue(keys.reasons.isEmpty, "no prompt after \(outcome)")
            XCTAssertTrue(signer.isEnrolled())
        }
        let keys = Keys()
        let signer = TransactionSigner(keys: keys, alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v2, now: { 1_793_000_000 })
        let screen = Scripted(.confirmed)
        do {
            _ = try await signer.confirmAndSign(operationId: operationId, body: body,
                                                summary: TransactionSummary(amount: "10", currency: "BRL", recipientName: "Ana", recipientKey: "k"), confirmation: screen)
            XCTFail("signed an invalid summary")
        } catch let thrown as TransactionError { XCTAssertEqual(thrown, .invalidSummary) }
        XCTAssertTrue(screen.shown.isEmpty)
        // v3 is never made without the screen.
        let v3 = TransactionSigner(keys: keys, alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v3, now: { 1_793_000_000 })
        do {
            _ = try await v3.sign(operationId: operationId, body: body)
            XCTFail("v3 without a summary")
        } catch let thrown as TransactionError { XCTAssertEqual(thrown, .invalidSummary) }
    }
}
