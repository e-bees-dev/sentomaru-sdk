import Foundation
import Sentomaru
import Shared

/// iOS implementation of the shared `IntegrityProvider`, over the NATIVE Swift SDK (`SentomaruClient`).
/// The Kotlin `suspend fun` is seen by Swift as a method with a completion handler (and as `async` when called from Swift).
public final class NativeIntegrityProvider: NSObject, IntegrityProvider, Sendable {
    private let client: SentomaruClient

    /// Placeholder scope and host: a real app uses its own organization, app, environment and consumer endpoints.
    public init(config: SentomaruConfig? = nil) throws {
        let config = try config ?? SentomaruConfig(organization: "example", app: "kmp-example", environment: "hml",
                                                   allowedHosts: ["consumer.example"],
                                                   enrollmentUrl: "https://consumer.example/enroll")
        self.client = try SentomaruClient.live(config: config)
        super.init()
    }

    public func snapshot(completionHandler: @escaping @Sendable (IntegrityOutcome?, Error?) -> Void) {
        let client = self.client
        Task {
            do {
                let state = try await client.state().rawValue
                let session = try await client.sessionId()
                completionHandler(IntegrityOutcome.Ok(state: state, sessionId: session), nil)
            } catch {
                // The native SDK's stable code, passed on unchanged (never a server body or a request value).
                completionHandler(IntegrityOutcome.Failed(code: Self.code(of: error)), nil)
            }
        }
    }

    /// `SentomaruError.code` is the stable code (e.g. `Unsupported:APP_ATTEST`); anything else is `ChannelError`, as in the bridges.
    static func code(of error: Error) -> String { (error as? SentomaruError)?.code ?? "ChannelError" }
}
