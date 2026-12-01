import CryptoKit
import Foundation
import ObjectiveC
import Security

/// Só para a pilha local (L58f): o backend de ensaio no Mac usa um certificado autoassinado, que a cadeia do sistema recusa. O laboratório aceita
/// esse certificado, e só ele, quando o SHA-256 do certificado folha for o `pinSha256` do `lab-config.json`, e só para `allowedHost`.
/// Fica fora do SDK: o SDK segue com a cadeia do sistema. Sem `pinSha256` (HML) nada aqui age. Nenhum valor é registrado.
enum LabPin {
    nonisolated(unsafe) private static var pin: (host: String, sha256: String)?
    private static let lock = NSLock()

    static func set(host: String, sha256: String?) {
        lock.lock(); defer { lock.unlock() }
        pin = sha256.map { (host: host.lowercased(), sha256: $0.lowercased()) }
    }

    static var current: (host: String, sha256: String)? { lock.lock(); defer { lock.unlock() }; return pin }

    /// Aceita só o certificado folha com o SHA-256 fixado; qualquer outro (ou outro host) segue o tratamento padrão do sistema.
    static func disposition(for challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust, let pin = current,
              challenge.protectionSpace.host.lowercased() == pin.host,
              let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first else { return (.performDefaultHandling, nil) }
        let digest = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02x", $0) }.joined()
        return digest == pin.sha256 ? (.useCredential, URLCredential(trust: trust)) : (.cancelAuthenticationChallenge, nil)
    }

    /// O SDK cria as sessões dele com um delegate interno (`Sentomaru.RefuseRedirects`) que só recusa redirecionamentos, então um certificado fora da cadeia do sistema falha.
    /// Só no laboratório e só com `pinSha256`: acrescenta a esse delegate, em tempo de execução, a resposta ao desafio de confiança do servidor, que passa pelo `disposition` acima
    /// (aceita só o certificado folha com o SHA-256 fixado, só para o host permitido). O SDK em si não muda.
    nonisolated(unsafe) private static var hooked = false
    static func installTrustHook() {
        lock.lock(); defer { lock.unlock() }
        guard !hooked, let cls = NSClassFromString("Sentomaru.RefuseRedirects") else { return }
        typealias Done = @convention(block) (Int, URLCredential?) -> Void
        let block: @convention(block) (AnyObject, URLSession, URLSessionTask, URLAuthenticationChallenge, Done) -> Void = { _, _, _, challenge, done in
            let (d, c) = LabPin.disposition(for: challenge); done(d.rawValue, c)
        }
        let sel = NSSelectorFromString("URLSession:task:didReceiveChallenge:completionHandler:")
        hooked = class_addMethod(cls, sel, imp_implementationWithBlock(block), "v@:@@@@?")
    }
}
