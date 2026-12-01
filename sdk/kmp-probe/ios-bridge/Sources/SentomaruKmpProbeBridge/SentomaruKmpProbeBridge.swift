import Foundation
import Sentomaru

/// K1 probe facade: one method, Objective-C types only (NSString / NSError, completion handler), no Swift-only type in
/// the signature. The scope below is a probe scope, not a real organization; no network call is made by `state`.
@objc(SentomaruKmpProbeBridge)
public final class SentomaruKmpProbeBridge: NSObject, Sendable {
    @objc public override init() { super.init() }

    /// `NotEnrolled` | `EnrollmentRequired` | `Enrolled` | `KeyInvalidated`, or an `NSError` whose `domain` is
    /// `SentomaruKmpProbe` and whose `localizedDescription` is the SDK's stable error code.
    @objc public func state(completion: @escaping @Sendable (String?, NSError?) -> Void) {
        Task {
            do {
                let config = try SentomaruConfig(organization: "probe", app: "kmp-probe", environment: "hml",
                                                 allowedHosts: ["consumer.example"],
                                                 enrollmentUrl: "https://consumer.example/enroll")
                let client = try SentomaruClient.live(config: config)
                completion(try await client.state().rawValue, nil)
            } catch {
                completion(nil, NSError(domain: "SentomaruKmpProbe", code: 1,
                                        userInfo: [NSLocalizedDescriptionKey: String(describing: error)]))
            }
        }
    }

    /// Same call over in-memory seams (no Keychain, no Secure Enclave, no App Attest, no network). Probe only: an
    /// unhosted Kotlin/Native test executable has no Keychain entitlement, so `state` above answers
    /// `StorageUnavailable` there. This one proves the Kotlin -> Swift SDK -> Kotlin round trip with a real value.
    @objc public func stateWithMemoryStore(completion: @escaping @Sendable (String?, NSError?) -> Void) {
        Task {
            do {
                let config = try SentomaruConfig(organization: "probe", app: "kmp-probe", environment: "hml",
                                                 allowedHosts: ["consumer.example"],
                                                 enrollmentUrl: "https://consumer.example/enroll")
                let client = SentomaruClient(config: config, keys: NoKeys(), store: MemoryStore(), appAttest: NoAppAttest())
                completion(try await client.state().rawValue, nil)
            } catch {
                completion(nil, NSError(domain: "SentomaruKmpProbe", code: 1,
                                        userInfo: [NSLocalizedDescriptionKey: String(describing: error)]))
            }
        }
    }
}

private final class MemoryStore: InstallationStore, @unchecked Sendable {
    private let lock = NSLock()
    private var value: InstallationRecord?
    func read() throws -> InstallationRecord? { lock.lock(); defer { lock.unlock() }; return value }
    func write(_ record: InstallationRecord?) throws { lock.lock(); defer { lock.unlock() }; value = record }
}

/// `state()` of an empty store touches no key.
private struct NoKeys: InstallationKeys {
    func exists(_ alias: String) throws -> Bool { false }
    func generate(_ alias: String) throws -> Data { throw SentomaruError.unsupported(.SECURE_ENCLAVE) }
    func publicKey(_ alias: String) throws -> Data { throw SentomaruError.unsupported(.SECURE_ENCLAVE) }
    func sign(_ alias: String, _ bytes: Data) throws -> Data { throw SentomaruError.unsupported(.SECURE_ENCLAVE) }
    func delete(_ alias: String) throws {}
    func deleteOwned(prefix: String) throws {}
}

private struct NoAppAttest: AppAttestService {
    var isSupported: Bool { false }
    func generateKey() async throws -> String { throw SentomaruError.unsupported(.APP_ATTEST) }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { throw SentomaruError.unsupported(.APP_ATTEST) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { throw SentomaruError.unsupported(.APP_ATTEST) }
}
