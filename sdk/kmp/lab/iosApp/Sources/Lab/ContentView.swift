import SwiftUI
import LabApp

/// Hosts the Compose UI. `lab-config.json` is read from the app bundle (a resource ignored by Git), or is nil.
/// Launch arguments: `-labauto` (full script) or `-labpolicy` (script and policy events) run without a tap.
public struct LabView: UIViewControllerRepresentable {
    public init() {}
    public func makeUIViewController(context: Context) -> UIViewController {
        let text = Bundle.main.url(forResource: "lab-config", withExtension: "json").flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        let args = CommandLine.arguments
        let mode: String? = args.contains("-labpolicy") ? "policy" : (args.contains("-labauto") ? "auto" : nil)
        return LabViewControllerKt.LabViewController(configText: text, autorunMode: mode)
    }
    public func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
