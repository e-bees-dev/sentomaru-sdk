import SwiftUI
import ComposeApp

/// Hosts the Compose UI (`MainViewController` of the shared module).
public struct ComposeView: UIViewControllerRepresentable {
    public init() {}
    public func makeUIViewController(context: Context) -> UIViewController { MainViewControllerKt.MainViewController() }
    public func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
