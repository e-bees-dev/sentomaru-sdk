import CryptoKit
import XCTest
@testable import Sentomaru

/// #833 (iOS, client side): the profiles without an amount against the fixed vector contracts/api/operation-summary-v1-vector.json
/// (the one the server's C# tests, the Kotlin tests and verification/sdk/test_operation_summary_vector.py read): canonical form,
/// hash, the screen of each profile (decision D2: only CPF and the random key masked) and `confirmAndSign` with a software key and
/// a scripted screen (no Secure Enclave, prompt or UIKit on the Mac host).
final class OperationSummaryTests: XCTestCase {
    private typealias Keys = TransactionSigningTests.SoftwareKeys
    private let operationId = "0123456789abcdef-op"
    private let body = Data(#"{"pix":{"tipo":"CPF"}}"#.utf8)

    final class Scripted: OperationSummaryConfirming, @unchecked Sendable {
        let outcome: ConfirmationOutcome
        var shown: [OperationSummary] = []
        init(_ outcome: ConfirmationOutcome) { self.outcome = outcome }
        func confirm(_ summary: OperationSummary) async -> ConfirmationOutcome {
            shown.append(summary)
            return outcome
        }
    }

    private func vector() throws -> [String: Any] {
        let file = try AppAttestVectorTests.repositoryFile("contracts/api/operation-summary-v1-vector.json")
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: try Data(contentsOf: file)) as? [String: Any])
    }

    /// The SDK side of the contract: a field outside the profile, an unknown or absent kind or a bad key type has no summary.
    private func operation(_ object: Any?) -> OperationSummary? {
        guard let m = object as? [String: Any], m.values.allSatisfy({ $0 is String }) else { return nil }
        switch m["kind"] as? String {
        case OperationSummary.pixKeyChangeKind?:
            guard Set(m.keys).isSubset(of: ["kind", "keyType", "newKey", "holderName", "holderInstitution"]),
                  let type = (m["keyType"] as? String).flatMap(PixKeyType.init(rawValue:)), let key = m["newKey"] as? String,
                  let holder = m["holderName"] as? String else { return nil }
            return .pixKeyChange(PixKeyChangeSummary(keyType: type, newKey: key, holderName: holder, holderInstitution: m["holderInstitution"] as? String))
        case OperationSummary.operationApprovalKind?:
            guard Set(m.keys).isSubset(of: ["kind", "action", "subject", "reference", "counterpartyName"]),
                  let action = m["action"] as? String, let subject = m["subject"] as? String else { return nil }
            return .operationApproval(OperationApprovalSummary(action: action, subject: subject, reference: m["reference"] as? String,
                                                               counterpartyName: m["counterpartyName"] as? String))
        default: return nil
        }
    }

    private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private func base64URL(_ value: String) throws -> Data {
        let padded = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - value.count % 4) % 4)
        return try XCTUnwrap(Data(base64Encoded: padded))
    }

    func testEveryCaseHasItsCanonicalFormHashAndScreenValue() throws {
        let v = try vector()
        for c in try XCTUnwrap(v["cases"] as? [[String: Any]]) {
            let s = try XCTUnwrap(operation(c["summary"]), c["case"] as? String ?? "")
            XCTAssertEqual(String(decoding: try XCTUnwrap(s.canonical()), as: UTF8.self), c["canonicalUtf8"] as? String)
            XCTAssertEqual(hex(try XCTUnwrap(s.hash())), c["hashHex"] as? String)
            if let shown = c["displayNewKey"] as? String, case .pixKeyChange(let p) = s {
                XCTAssertEqual(p.keyType.display(p.newKey), shown)
                XCTAssertEqual(ConfirmationScreen.of(s, ConfirmationTexts()).rows[1].value, shown)
            }
        }
    }

    func testDecomposedHolderSameMaskAndRefusedSummaries() throws {
        let v = try vector()
        let cases = try XCTUnwrap(v["cases"] as? [[String: Any]])
        for same in try XCTUnwrap(v["sameCanonical"] as? [[String: Any]]) {
            let index = try XCTUnwrap((same["equalsCase"] as? NSNumber)?.intValue)
            XCTAssertEqual(String(decoding: try XCTUnwrap(operation(same["summary"])?.canonical()), as: UTF8.self), cases[index]["canonicalUtf8"] as? String)
        }
        for twin in try XCTUnwrap(v["sameMaskDifferentHash"] as? [[String: Any]]) {
            let pair = try XCTUnwrap(twin["summaries"] as? [Any]).map { operation($0) }
            guard case .pixKeyChange(let a)? = pair[0], case .pixKeyChange(let b)? = pair[1] else { return XCTFail("not two key changes") }
            XCTAssertEqual(a.keyType.display(a.newKey), twin["displayNewKey"] as? String)
            XCTAssertEqual(b.keyType.display(b.newKey), twin["displayNewKey"] as? String)
            XCTAssertNotEqual(pair[0]?.hash(), pair[1]?.hash())
        }
        for refused in try XCTUnwrap(v["refusedSummaries"] as? [[String: Any]]) {
            XCTAssertNil(operation(refused["summary"])?.canonical(), refused["case"] as? String ?? "")
        }
    }

    func testTheSignedExampleIsTheV3BytesOfTheSdk() throws {
        let v = try vector()
        let signed = try XCTUnwrap(v["signed"] as? [String: Any])
        let cases = try XCTUnwrap(v["cases"] as? [[String: Any]])
        let index = try XCTUnwrap((signed["caseIndex"] as? NSNumber)?.intValue)
        let hash = try XCTUnwrap(operation(cases[index]["summary"])?.hash())
        let message = TransactionSignature.message(nonce: try base64URL(try XCTUnwrap(signed["nonceBase64Url"] as? String)),
                                                   issuedAt: try XCTUnwrap((signed["issuedAt"] as? NSNumber)?.intValue),
                                                   operationId: try XCTUnwrap(signed["operationId"] as? String),
                                                   body: Data(try XCTUnwrap(signed["bodyUtf8"] as? String).utf8), summaryHash: hash)
        XCTAssertEqual(String(decoding: message, as: UTF8.self), signed["signedBytes"] as? String)
        let key = try P256.Signing.PublicKey(derRepresentation: try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(signed["publicKeySpkiBase64"] as? String))))
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: try base64URL(try XCTUnwrap(signed["signatureP1363Base64Url"] as? String)))
        XCTAssertTrue(key.isValidSignature(signature, for: message))
    }

    func testConfirmAndSignSignsBothProfilesOverTheHashShown() async throws {
        let pix = OperationSummary.pixKeyChange(PixKeyChangeSummary(keyType: .cpf, newKey: "12345678909", holderName: "Jo\u{0061}\u{0303}o"))
        let approval = OperationSummary.operationApproval(OperationApprovalSummary(action: "demand_completion", subject: "Demanda 4821", reference: "DEM-4821"))
        for summary in [pix, approval] {
            let signer = TransactionSigner(keys: Keys(), alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v2, now: { 1_793_000_000 })
            let spki = try signer.stageKey()
            try signer.commitKey()
            let screen = Scripted(.confirmed)
            let header = try await signer.confirmAndSign(operationId: operationId, body: body, summary: summary, confirmation: screen)
            XCTAssertEqual(screen.shown, [try XCTUnwrap(summary.normalized())])
            let parts = header.split(separator: ".").map(String.init)
            XCTAssertEqual(parts[0], "sentomaru-tx-v3")
            let hash = try XCTUnwrap(summary.hash())
            XCTAssertEqual(parts[3], TransactionSignature.base64URL(hash))
            let publicKey = try P256.Signing.PublicKey(derRepresentation: spki)
            XCTAssertTrue(publicKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: try base64URL(parts[4])),
                                                     for: TransactionSignature.message(nonce: Data(repeating: 1, count: 16), issuedAt: 1_793_000_000,
                                                                                       operationId: operationId, body: body, summaryHash: hash)))
        }
    }

    func testAnInvalidSummaryOrACancelledScreenSignsNothing() async throws {
        let signer = TransactionSigner(keys: Keys(), alias: "a.tx", nonce: { Data(repeating: 1, count: 16) }, version: .v2, now: { 1_793_000_000 })
        _ = try signer.stageKey()
        try signer.commitKey()
        let screen = Scripted(.confirmed)
        for bad in [OperationSummary.pixKeyChange(PixKeyChangeSummary(keyType: .cpf, newKey: "123.456.789-09", holderName: "Ana")),
                    .pixKeyChange(PixKeyChangeSummary(keyType: .email, newKey: "Ana@exemplo.invalid", holderName: "Ana")),
                    .operationApproval(OperationApprovalSummary(action: "Demand", subject: "Demanda")),
                    .operationApproval(OperationApprovalSummary(action: "demand_completion", subject: "x", reference: "DEM 1"))] {
            do {
                _ = try await signer.confirmAndSign(operationId: operationId, body: body, summary: bad, confirmation: screen)
                XCTFail("an invalid summary was signed")
            } catch TransactionError.invalidSummary {}
        }
        XCTAssertTrue(screen.shown.isEmpty)
        let ok = OperationSummary.operationApproval(OperationApprovalSummary(action: "a", subject: "b"))
        do { _ = try await signer.confirmAndSign(operationId: operationId, body: body, summary: ok, confirmation: Scripted(.cancelled)); XCTFail() }
        catch TransactionError.cancelled {}
        do { _ = try await signer.confirmAndSign(operationId: operationId, body: body, summary: ok, confirmation: Scripted(.screenCaptured)); XCTFail() }
        catch TransactionError.screenCaptured {}
    }

    /// Decision D2 and the section 6 texts: masked only CPF and the random key (with the note); no value in the description.
    func testTheScreenMasksOnlyCpfAndTheRandomKeyAndShowsTheActionCodeWithoutALabel() {
        let texts = ConfirmationTexts()
        let cpf = ConfirmationScreen.of(.pixKeyChange(PixKeyChangeSummary(keyType: .cpf, newKey: "12345678909", holderName: "Ana", holderInstitution: "Banco")), texts)
        XCTAssertEqual(cpf.title, "Confirme a nova chave PIX")
        XCTAssertEqual(cpf.rows.map { [$0.caption, $0.value] }, [["Tipo de chave", "CPF"], ["Nova chave", "***.456.789-**"], ["Titular", "Ana"], ["Instituição", "Banco"]])
        XCTAssertEqual(cpf.note, "Parte da chave está oculta.")
        let email = ConfirmationScreen.of(.pixKeyChange(PixKeyChangeSummary(keyType: .email, newKey: "ana@exemplo.invalid", holderName: "Ana")), texts)
        XCTAssertEqual(email.rows[1].value, "ana@exemplo.invalid")
        XCTAssertNil(email.note)
        XCTAssertEqual(PixKeyType.phone.display("+5511900000000"), "+55 (11) 90000-0000")
        let approval = OperationSummary.operationApproval(OperationApprovalSummary(action: "demand_completion", subject: "Demanda 4821", counterpartyName: "Oficina"))
        XCTAssertEqual(ConfirmationScreen.of(approval, texts).rows.map { [$0.caption, $0.value] },
                       [["Ação", "demand_completion"], ["Assunto", "Demanda 4821"], ["Outra parte", "Oficina"]])
        var english = ConfirmationTexts()
        english.action = "Action"
        english.actionLabels = ["demand_completion": "Complete request"]
        XCTAssertEqual(ConfirmationScreen.of(approval, english).rows[0], ConfirmationScreen.Row(caption: "Action", value: "Complete request"))
        // The payment screen is unchanged.
        let payment = ConfirmationScreen.of(TransactionSummary(amount: "10.00", currency: "BRL", recipientName: "Ana", recipientKey: "k"), texts)
        XCTAssertEqual(payment.rows.map(\.value), ["BRL 10.00", "Ana", "k"])
        for text in [String(describing: approval), String(describing: PixKeyChangeSummary(keyType: .cpf, newKey: "12345678909", holderName: "Ana"))] {
            for value in ["12345678909", "Ana", "Demanda", "Oficina"] { XCTAssertFalse(text.contains(value), text) }
        }
    }
}
