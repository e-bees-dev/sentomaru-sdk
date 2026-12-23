import Foundation

/// The App Attest part of an enrollment body (contract v1.7 `AppAttestDto`).
struct AppAttestEvidence: Sendable {
    let keyId: String
    let attestationObject: Data
}

/// Fixed JSON schema of the enrollment body, only validated base64/boolean values (no arbitrary-string escaping):
/// `{"challenge","requiresHardware","publicKey","attestationFormat":"apple-app-attest","appAttest":{"keyId",
/// "attestationObject"}[,"predecessor":{...}]}`. Same member order as the Android body, with the App Attest members
/// where Android puts `attestationChain`.
///
/// `requiresHardware` is always false: the app's own `requiresHardware` never accepts `device_attested` (D-IOS9), so
/// `true` would always be refused with 422 on iOS.
enum EnrollmentBody {
    /// `config` nil (test vectors with no `SentomaruConfig` of their own) omits `sdkModes` entirely: the body is
    /// byte-identical to before D-F1. A real [SentomaruClient] always passes its own config.
    ///
    /// G18: `deviceId` (the Keychain device identifier, `DeviceIdentifier`) is written after the predecessor and before
    /// `sdkModes` only when it has the wire form; nil or anything else writes nothing.
    static func encode(token: String, publicKey: Data, appAttest: AppAttestEvidence, predecessor: String = "",
        config: SentomaruConfig? = nil, deviceId: String? = nil) throws -> Data {
        guard CanonicalBase64.decode(token) != nil, AppAttestBinding.validKeyId(appAttest.keyId),
              (1...AppAttestBinding.maxAttestationObject).contains(appAttest.attestationObject.count)
        else { throw SentomaruError.keyUnavailable }
        let text = "{\"challenge\":\"\(token)\",\"requiresHardware\":false," +
            "\"publicKey\":\"\(publicKey.base64EncodedString())\"," +
            "\"attestationFormat\":\"apple-app-attest\"," +
            "\"appAttest\":{\"keyId\":\"\(appAttest.keyId)\",\"attestationObject\":\"\(appAttest.attestationObject.base64EncodedString())\"}" +
            predecessor + (DeviceIdentifier.acceptable(deviceId).map { ",\"deviceId\":\"\($0)\"" } ?? "") +
            (config.map(SdkModesJson.encode) ?? "") + "}"
        return Data(text.utf8)
    }
}

/// D-F1 (ativação de módulos em cliente novo, Fase F): the SDK's own self-declaration, additive member of the
/// enrollment/reattestation body (contract v1.20). `playIntegrity` is always `unsupported` on iOS: Play Integrity is a
/// Google API, and [SentomaruConfig.playIntegrityCloudProjectNumber] does not exist on this platform. Purely
/// informational: never read back by the SDK itself.
enum SdkModesJson {
    static let sdk = "sentomaru_ios"
    static let sdkVersion = "1.0.0-rc.5"

    /// Plano 43, lacuna 8: `sentomaru_ios`, or `sentomaru_ios+<wrapper>` when a wrapper built the config.
    static func sdkName(_ config: SentomaruConfig) -> String { config.wrapper.map { "\(sdk)+\($0)" } ?? sdk }

    static func encode(_ config: SentomaruConfig) -> String {
        ",\"sdkModes\":{\"enforce\":\(config.declaredEnforce),\"installationResponse\":\(config.declaredInstallationResponse)," +
            "\"playIntegrity\":\"unsupported\",\"sdk\":\"\(sdkName(config))\",\"sdkVersion\":\"\(sdkVersion)\"}"
    }
}

/// D-04d (the Sentomaru re-enrollment API contract): the proof a `rotate` carries so the server re-enrolls the current
/// installation. Signed with the CURRENT key over the scope, the previous installation id, this rotation's challenge id
/// and the SHA-256 (hex) of the NEW key's SPKI. Byte-identical to the Android `ReenrollmentProof.message`.
enum ReenrollmentProof {
    static let label = "sentomaru-reenroll-v1"

    static func message(config: SentomaruConfig, previousInstallation: String, challengeId: String, newKeySpki: Data) -> Data {
        Data([label, config.organization, config.app, config.environment, previousInstallation.lowercased(),
              challengeId.lowercased(), Hashing.hex(Hashing.sha256(newKeySpki))].joined(separator: "\n").utf8)
    }

    /// `,"predecessor":{"installationId":"<lowercase UUID>","signature":"<standard base64 of 64 bytes>"}`.
    static func member(previousInstallation: String, signature: Data) -> String {
        ",\"predecessor\":{\"installationId\":\"\(previousInstallation.lowercased())\"," +
            "\"signature\":\"\(signature.base64EncodedString())\"}"
    }
}

/// G18 (decision of 14/12/2026): the device identifier declared at enrollment (`deviceId`), so the server keeps a suspended
/// device suspended after `reset()` + `enroll()` with another account. A random UUID kept in its own Keychain item
/// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, never synchronizable, a service that `reset()` and the reinstall
/// fail-safe never delete): it survives a reinstall in current iOS practice and is gone after a device erase or when the
/// Keychain is wiped (jailbreak). Declared, not attested; the server keeps only a keyed pseudonym of it. DeviceCheck (Apple
/// per-device bits) would need the owner's Apple key on the server: not used.
public protocol DeviceIdentifierSource: Sendable {
    /// The identifier, or nil when it cannot be read nor created (the enrollment then declares none).
    func identifier() -> String?
}

enum DeviceIdentifier {
    /// Lowercase hex and '-', 8 to 64 characters, starting with a hex digit (the same wire form as Android).
    static func acceptable(_ value: String?) -> String? {
        guard let lower = value?.lowercased(), (8...64).contains(lower.utf8.count), let first = lower.utf8.first,
              first != UInt8(ascii: "-"),
              lower.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) || $0 == UInt8(ascii: "-") })
        else { return nil }
        return lower
    }
}

/// The production source: one item (account `device-id-v1`) in the data protection Keychain under its own service.
public struct KeychainDeviceIdentifier: DeviceIdentifierSource {
    public static let defaultService = "br.com.ebees.sentomaru.device"
    static let account = "device-id-v1"
    let items: KeychainItems

    public init(service: String = KeychainDeviceIdentifier.defaultService) {
        self.init(location: .dataProtection(service: service))
    }

    init(location: KeychainLocation) { self.items = KeychainItems(location: location) }

    public func identifier() -> String? {
        if let data = try? items.get(Self.account), let stored = DeviceIdentifier.acceptable(String(data: data, encoding: .utf8)) {
            return stored
        }
        let fresh = UUID().uuidString.lowercased()
        guard (try? items.set(Self.account, Data(fresh.utf8))) != nil else { return nil }
        return fresh
    }
}
