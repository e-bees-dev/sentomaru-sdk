import SwiftUI
import Shared

/// Shows the native `state()`/`sessionId()` through the shared `IntegrityProvider`. No enroll, no network.
public struct ContentView: View {
    @State private var text = "..."
    public init() {}

    public var body: some View {
        Text(text).padding().task {
            do {
                let provider: IntegrityProvider = try NativeIntegrityProvider()
                let outcome = try await provider.snapshot()
                text = IntegrityProviderKt.describe(outcome: outcome)
            } catch {
                text = "error=\(error)"
            }
        }
    }
}
