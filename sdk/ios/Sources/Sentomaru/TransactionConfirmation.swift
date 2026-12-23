import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Plan 44 F4: what the confirmation screen returns. `screenCaptured` and `cancelled` are recoverable: nothing was signed.
public enum ConfirmationOutcome: Sendable, Equatable { case confirmed, cancelled, screenCaptured }

/// Port of the SDK's confirmation screen. `TransactionSigner.confirmAndSign` signs only after `.confirmed`. The production
/// implementation is `ProtectedTransactionConfirmation` (UIKit); tests use their own.
public protocol TransactionConfirming: Sendable {
    /// Shows the (already normalized) summary and waits for the person. Called once per signature.
    func confirm(_ summary: TransactionSummary) async -> ConfirmationOutcome
}

/// #833: the port of the confirmation screen for the summaries of operations without an amount (`OperationSummary`). Apart from
/// `TransactionConfirming`, so an app's own payment screen keeps compiling and never receives these profiles.
/// `ProtectedTransactionConfirmation` implements both.
public protocol OperationSummaryConfirming: Sendable {
    /// Shows the (already normalized) summary and waits for the person. Called once per signature.
    func confirm(_ summary: OperationSummary) async -> ConfirmationOutcome
}

/// Texts of the confirmation screen. The defaults are Portuguese; the app passes its own for other languages. The amount is
/// shown as `currency amount` (the canonical `1250.00`, never reformatted, so what is shown is what is signed).
public struct ConfirmationTexts: Sendable {
    public var title = "Confirme a operação"
    public var amount = "Valor"
    public var recipient = "Favorecido"
    public var key = "Chave"
    public var institution = "Instituição"
    public var confirm = "Confirmar"
    public var cancel = "Cancelar"
    public var captured = "A tela está sendo gravada ou espelhada. Interrompa a gravação para confirmar."
    // #833 (operation-summary contract, section 6): captions of the profiles without an amount; Portuguese defaults (decision D6).
    public var pixKeyTitle = "Confirme a nova chave PIX"
    public var keyType = "Tipo de chave"
    public var keyTypeLabels: [PixKeyType: String] = [.cpf: "CPF", .cnpj: "CNPJ", .phone: "Celular", .email: "E-mail", .evp: "Chave aleatória"]
    public var newKey = "Nova chave"
    public var holder = "Titular"
    public var maskedKeyNote = "Parte da chave está oculta."
    public var approvalTitle = "Confirme a operação"
    public var action = "Ação"
    public var subject = "Assunto"
    public var reference = "Referência"
    public var counterparty = "Outra parte"
    /// The label of each action code, in the app's language. Without one the screen shows the code itself (never an empty row).
    public var actionLabels: [String: String] = [:]
    public init() {}
}

/// What the confirmation screen draws: title, caption/value rows and, only for a masked key, the note that part of it is hidden.
/// A function of the summary fields only (K06); the app's texts are captions. Kept apart from UIKit so it is tested anywhere.
public struct ConfirmationScreen: Sendable, Equatable {
    public struct Row: Sendable, Equatable {
        public let caption: String
        public let value: String
    }

    public let title: String
    public let rows: [Row]
    public let note: String?

    public static func of(_ summary: TransactionSummary, _ texts: ConfirmationTexts) -> ConfirmationScreen {
        var rows = [Row(caption: texts.amount, value: summary.currency + " " + summary.amount),
                    Row(caption: texts.recipient, value: summary.recipientName), Row(caption: texts.key, value: summary.recipientKey)]
        if let institution = summary.recipientInstitution { rows.append(Row(caption: texts.institution, value: institution)) }
        return ConfirmationScreen(title: texts.title, rows: rows, note: nil)
    }

    /// The new PIX key is drawn as `PixKeyType.display` says (decision D2); an action without a label shows its code.
    public static func of(_ summary: OperationSummary, _ texts: ConfirmationTexts) -> ConfirmationScreen {
        switch summary {
        case .pixKeyChange(let s):
            var rows = [Row(caption: texts.keyType, value: texts.keyTypeLabels[s.keyType] ?? s.keyType.rawValue),
                        Row(caption: texts.newKey, value: s.keyType.display(s.newKey) ?? ""), Row(caption: texts.holder, value: s.holderName)]
            if let institution = s.holderInstitution { rows.append(Row(caption: texts.institution, value: institution)) }
            return ConfirmationScreen(title: texts.pixKeyTitle, rows: rows, note: s.keyType.masked ? texts.maskedKeyNote : nil)
        case .operationApproval(let s):
            let label = texts.actionLabels[s.action].flatMap { $0.isEmpty ? nil : $0 } ?? s.action
            var rows = [Row(caption: texts.action, value: label), Row(caption: texts.subject, value: s.subject)]
            if let reference = s.reference { rows.append(Row(caption: texts.reference, value: reference)) }
            if let counterparty = s.counterpartyName { rows.append(Row(caption: texts.counterparty, value: counterparty)) }
            return ConfirmationScreen(title: texts.approvalTitle, rows: rows, note: nil)
        }
    }
}

#if canImport(UIKit)
/// Plan 44 F4, iOS: the SDK's own full-screen confirmation, presented over the app's view controller. What it does on iOS
/// (no FLAG_SECURE, no overlay permission and no accessibility service exist for third-party apps on iOS, so the Android marks
/// have no twin here):
/// - refuses to confirm while the screen is captured (recording, AirPlay or mirroring: `UIScreen.isCaptured`), and ends with
///   `.screenCaptured` if a capture starts while it is open;
/// - hides its content when the app leaves the foreground (the app switcher snapshot shows a blank screen);
/// - enables the confirm button only after a short delay, so a tap aimed at the app's own screen does not land on it;
/// - cannot be swiped away (`isModalInPresentation`): only its buttons end it.
/// LIMIT: iOS gives no way to block a screenshot; one is taken after the fact. This screen proves nothing about what the person
/// read; the signature proves that a biometric of this device approved this summary.
@MainActor
public final class ProtectedTransactionConfirmation: TransactionConfirming, OperationSummaryConfirming {
    private weak var presenter: UIViewController?
    private let texts: ConfirmationTexts
    private let armDelay: TimeInterval

    public init(presenter: UIViewController, texts: ConfirmationTexts = ConfirmationTexts(), armDelay: TimeInterval = 0.6) {
        self.presenter = presenter
        self.texts = texts
        self.armDelay = armDelay
    }

    private enum Content: Sendable {
        case payment(TransactionSummary)
        case operation(OperationSummary)
    }

    public nonisolated func confirm(_ summary: TransactionSummary) async -> ConfirmationOutcome {
        await present(.payment(summary))
    }

    public nonisolated func confirm(_ summary: OperationSummary) async -> ConfirmationOutcome {
        await present(.operation(summary))
    }

    private func present(_ summary: Content) async -> ConfirmationOutcome {
        guard let presenter else { return .cancelled }
        if Self.isCaptured(presenter) { return .screenCaptured }
        let content: ConfirmationScreen
        switch summary {
        case .payment(let s): content = ConfirmationScreen.of(s, texts)
        case .operation(let s): content = ConfirmationScreen.of(s, texts)
        }
        return await withCheckedContinuation { continuation in
            let controller = ConfirmationViewController(screen: content, texts: texts, armDelay: armDelay) { outcome in
                continuation.resume(returning: outcome)
            }
            presenter.present(controller, animated: true)
        }
    }

    static func isCaptured(_ controller: UIViewController) -> Bool {
        (controller.view.window?.windowScene?.screen ?? UIScreen.main).isCaptured
    }
}

@MainActor
final class ConfirmationViewController: UIViewController {
    private let screen: ConfirmationScreen
    private let texts: ConfirmationTexts
    private let armDelay: TimeInterval
    private var finish: ((ConfirmationOutcome) -> Void)?
    private let confirmButton = UIButton(type: .system)
    private let shield = UIView()
    private var observers: [NSObjectProtocol] = []

    init(screen: ConfirmationScreen, texts: ConfirmationTexts, armDelay: TimeInterval, finish: @escaping (ConfirmationOutcome) -> Void) {
        self.screen = screen
        self.texts = texts
        self.armDelay = armDelay
        self.finish = finish
        super.init(nibName: nil, bundle: nil)
        modalPresentationStyle = .fullScreen
        isModalInPresentation = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) is not supported") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        let stack = UIStackView()
        stack.axis = .vertical
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.addArrangedSubview(label(screen.title, style: .title2))
        for item in screen.rows { stack.addArrangedSubview(row(item.caption, item.value)) }
        if let note = screen.note { stack.addArrangedSubview(label(note, style: .footnote)) }
        confirmButton.setTitle(texts.confirm, for: .normal)
        confirmButton.isEnabled = false
        confirmButton.addAction(UIAction { [weak self] _ in self?.tapConfirm() }, for: .touchUpInside)
        let cancel = UIButton(type: .system)
        cancel.setTitle(texts.cancel, for: .normal)
        cancel.addAction(UIAction { [weak self] _ in self?.end(.cancelled) }, for: .touchUpInside)
        stack.addArrangedSubview(confirmButton)
        stack.addArrangedSubview(cancel)
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
            stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
        shield.backgroundColor = .systemBackground
        shield.isHidden = true
        shield.frame = view.bounds
        shield.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(shield)
        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.shield.isHidden = false }
            },
            center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.shield.isHidden = true }
            },
            center.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.captureChanged() }
            },
        ]
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        DispatchQueue.main.asyncAfter(deadline: .now() + armDelay) { [weak self] in self?.confirmButton.isEnabled = true }
    }

    private func tapConfirm() {
        end(ProtectedTransactionConfirmation.isCaptured(self) ? .screenCaptured : .confirmed)
    }

    private func captureChanged() {
        if ProtectedTransactionConfirmation.isCaptured(self) { end(.screenCaptured) }
    }

    private func end(_ outcome: ConfirmationOutcome) {
        guard let finish else { return }
        self.finish = nil
        observers.forEach(NotificationCenter.default.removeObserver)
        observers = []
        dismiss(animated: true) { finish(outcome) }
    }

    private func label(_ text: String, style: UIFont.TextStyle) -> UILabel {
        let label = UILabel()
        label.text = text
        label.font = .preferredFont(forTextStyle: style)
        label.adjustsFontForContentSizeCategory = true
        label.numberOfLines = 0
        return label
    }

    private func row(_ caption: String, _ value: String) -> UIView {
        let stack = UIStackView(arrangedSubviews: [label(caption, style: .caption1), label(value, style: .body)])
        stack.axis = .vertical
        stack.spacing = 2
        stack.isAccessibilityElement = true
        stack.accessibilityLabel = caption + ": " + value
        return stack
    }
}
#endif
