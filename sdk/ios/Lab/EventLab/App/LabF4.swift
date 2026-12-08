import CryptoKit
import Foundation
import Sentomaru
import UIKit

/// Plano 44 F4 no iPhone, sem rede e sem HML: cria uma chave transacional NOVA na Secure Enclave (`biometryCurrentSet`), mostra a
/// confirmação protegida do SDK com um resumo FICTÍCIO fixo, assina v3 com Face ID ou Touch ID e verifica a assinatura no próprio
/// aparelho com a chave pública: sobre o resumo exibido verifica; sobre um resumo alterado, não (o que o servidor chama de
/// `tx-summary-mismatch`). A chave é apagada no fim de cada corrida. O log leva só códigos fixos: nunca o resumo, o cabeçalho,
/// a chave ou a assinatura. O roteiro do dono fica no plano 44 F4 (prova no iPhone), fora do pacote exportado.
@MainActor
enum LabF4 {
    struct Result { let status: String; let detail: String }

    static func run(presenter: UIViewController) async -> Result {
        let keys = SecureEnclaveTransactionKeys(service: "br.com.ebees.sentomaru.lab.f4")
        let signer = TransactionSigner(keys: keys, installationAlias: "lab-f4")
        defer { signer.discard() }
        let summary = TransactionSummary(amount: "12.34", currency: "BRL", recipientName: "Favorecido Fictício de Teste",
                                         recipientKey: "lab-f4@exemplo.invalid", recipientInstitution: "Banco Fictício de Teste")
        let body = Data(#"{"pix":{"valor":"12.34","chave":"lab-f4@exemplo.invalid"}}"#.utf8)
        let operationId = "lab-f4-" + UUID().uuidString.lowercased().prefix(18)
        do {
            let spki = try signer.stageKey(biometricOnly: true)
            try signer.commitKey()
            let header = try await signer.confirmAndSign(operationId: String(operationId), body: body, summary: summary,
                                                         confirmation: ProtectedTransactionConfirmation(presenter: presenter))
            let parts = header.split(separator: ".").map(String.init)
            guard parts.count == 5, parts[0] == "sentomaru-tx-v3", let issuedAt = Int(parts[2]),
                  let nonce = base64URL(parts[1]), let raw = base64URL(parts[4]), let hash = summary.hash(),
                  let tampered = TransactionSummary(amount: "12.34", currency: "BRL", recipientName: "Outro Favorecido",
                                                    recipientKey: "lab-f4@exemplo.invalid").hash()
            else { return Result(status: "ERRO", detail: "cabecalho-fora-do-formato") }
            let key = try P256.Signing.PublicKey(derRepresentation: spki)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: raw)
            let shown = key.isValidSignature(signature, for: TransactionSignature.message(nonce: nonce, issuedAt: issuedAt, operationId: String(operationId), body: body, summaryHash: hash))
            let other = key.isValidSignature(signature, for: TransactionSignature.message(nonce: nonce, issuedAt: issuedAt, operationId: String(operationId), body: body, summaryHash: tampered))
            return Result(status: shown && !other ? "OK" : "ERRO", detail: "v3 verificada=\(shown) resumo-alterado-verifica=\(other)")
        } catch let error as TransactionError {
            return Result(status: error == .cancelled || error == .screenCaptured ? "RECUSADO" : "ERRO", detail: "\(error)")
        } catch {
            return Result(status: "ERRO", detail: "falha-inesperada")
        }
    }

    private static func base64URL(_ value: String) -> Data? {
        Data(base64Encoded: value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
             + String(repeating: "=", count: (4 - value.count % 4) % 4))
    }
}
