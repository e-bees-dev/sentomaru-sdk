import CryptoKit
import Foundation

/// C-03 (iOS port of the Flutter plugin's `spki.dart`): the pin of an X.509 certificate in the profile format,
/// `sha256/` + standard base64 of the SHA-256 of the DER `SubjectPublicKeyInfo` — the same value
/// `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64` gives. `Security`
/// has no public API that returns the SPKI DER directly (`SecKeyCopyExternalRepresentation` gives the raw key
/// material in X9.63/PKCS#1 form, not the ASN.1 structure with the algorithm identifier the pin is computed over), so
/// this walks the certificate's own DER the same minimal way the Dart side does, from the same input (the leaf
/// certificate's DER bytes), to stay byte-for-byte compatible with the Android and Flutter pins of the same server
/// key — never from a reconstructed key, which would need to special-case every key type and curve.
enum SPKI {
    /// nil when `certificateDer` is not a DER certificate this minimal reader can walk.
    static func pin(_ certificateDer: [UInt8]) -> String? {
        guard let spki = subjectPublicKeyInfo(certificateDer) else { return nil }
        return "sha256/" + Data(SHA256.hash(data: spki)).base64EncodedString()
    }

    /// The DER bytes (tag, length and value) of the `subjectPublicKeyInfo` of a DER X.509 certificate (RFC 5280 §4.1),
    /// or nil on anything else. Minimal and strict: definite lengths only (DER), every length inside its parent, the
    /// certificate exactly the whole input, the fields of `tbsCertificate` in their fixed order with their universal
    /// tags (`[0] version` optional, `serialNumber`, `signature`, `issuer`, `validity`, `subject`, then the key).
    static func subjectPublicKeyInfo(_ der: [UInt8]) -> [UInt8]? {
        guard let cert = Tlv.read(der, 0, der.count), cert.tag == 0x30, cert.end == der.count else { return nil }
        guard let tbs = Tlv.read(der, cert.valueStart, cert.end), tbs.tag == 0x30 else { return nil }
        var offset = tbs.valueStart
        var field = Tlv.read(der, offset, tbs.end)
        if let f = field, f.tag == 0xA0 {
            offset = f.end
            field = Tlv.read(der, offset, tbs.end)
        }
        // serialNumber INTEGER, then signature, issuer, validity and subject, all SEQUENCE.
        for tag: UInt8 in [0x02, 0x30, 0x30, 0x30, 0x30] {
            guard let f = field, f.tag == tag else { return nil }
            offset = f.end
            field = Tlv.read(der, offset, tbs.end)
        }
        guard let key = field, key.tag == 0x30 else { return nil }
        return Array(der[key.start..<key.end])
    }

    private struct Tlv {
        let tag: UInt8
        let start: Int
        let valueStart: Int
        let end: Int

        /// One TLV at `start`, fully inside `limit`; single-byte tags only (all X.509 fields read here are).
        static func read(_ bytes: [UInt8], _ start: Int, _ limit: Int) -> Tlv? {
            guard start >= 0, start + 2 <= limit, limit <= bytes.count else { return nil }
            let tag = bytes[start]
            guard tag & 0x1F != 0x1F else { return nil }
            var offset = start + 1
            let first = bytes[offset]
            offset += 1
            var length: Int
            if first < 0x80 {
                length = Int(first)
            } else {
                let count = Int(first & 0x7F)
                // 0x80 is the indefinite length (BER, not DER); more than 4 length bytes cannot be a certificate here.
                guard count > 0, count <= 4, offset + count <= limit else { return nil }
                length = 0
                for _ in 0..<count {
                    length = (length << 8) | Int(bytes[offset])
                    offset += 1
                }
                // DER: the shortest form (no leading zero byte, long form only from 128).
                guard length >= 0x80, !(count > 1 && bytes[offset - count] == 0) else { return nil }
            }
            let end = offset + length
            guard end <= limit else { return nil }
            return Tlv(tag: tag, start: start, valueStart: offset, end: end)
        }
    }
}
