import EventLabKit
import Foundation
import os
import Sentomaru
import UIKit

/// Tela de botões do laboratório. Lançamento automático: `xcrun devicectl device process launch --device <id> br.com.ebees.sentomaru.lab -labauto`
/// (roteiro completo) ou `-labpolicy` (roteiro e eventos das políticas). A configuração vem de `lab-config.json`
/// (Documents do app, ou o recurso do pacote), nunca do repositório.
@MainActor
final class LabViewController: UIViewController {
    private let logger = Logger(subsystem: "br.com.ebees.sentomaru.lab", category: LabLog.tag)
    private var log: LabLog!
    private var runner: LabRunner?
    private var configProblem: String?
    private var buttons: [UIButton] = []
    private let logLabel = UILabel()
    private let scroll = UIScrollView()
    private var actionsByTag: [Int: LabAction] = [:]

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0x0C / 255, green: 0x1D / 255, blue: 0x4A / 255, alpha: 1)
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let logURL = docs.appendingPathComponent("lab.log")
        let logger = self.logger
        let stamp = LabViewController.stamp
        log = LabLog(console: { line in
            logger.info("\(line, privacy: .public)")
            print("\(LabLog.tag) \(line)"); fflush(stdout)
        }, persist: { line in
            guard let data = (line + "\n").data(using: .utf8) else { return }
            if let handle = try? FileHandle(forWritingTo: logURL) { _ = try? handle.seekToEnd(); try? handle.write(contentsOf: data); try? handle.close() }
            else { try? data.write(to: logURL) }
        }, smokeSink: { line in
            logger.info("\(LabLog.smokeTag): \(line, privacy: .public)")
            print("\(LabLog.smokeTag): \(line)"); fflush(stdout)
        }, now: { stamp.string(from: Date()) })
        buildScreen()
        log.onChange = { [weak self] in DispatchQueue.main.async { self?.refreshLog() } }

        // `-labrasp [N]`: corridas limpas do RASP, sem lab-config.json nem rede.
        if let runs = RaspCleanRun.launchCount(arguments: CommandLine.arguments) {
            runRaspCleanRuns(runs, docs: docs)
            return
        }

        let config: LabConfig? = loadConfig(docs: docs)
        if let config {
            runner = LabRunner(port: LabSdk(), log: log) { config }
            log.line("Laboratório pronto", "OK", "comece por Inicializar")
            log.line("Aparelho", "OK", "iOS \(UIDevice.current.systemVersion)")
            // `-labreset`: apaga o estado antes do roteiro, para o primeiro enroll ser novo (o Keychain sobrevive à desinstalação).
            let pre: [LabAction] = CommandLine.arguments.contains("-labreset") ? [.initialize, .reset] : []
            if let steps = LabSteps.steps(from: CommandLine.arguments) { triggerSteps(steps) } else {
            switch LaunchMode.from(arguments: CommandLine.arguments) {
            case .auto: trigger(pre + [.runAll])
            case .policy: trigger(pre + [.runAll, .runPolicy])
            case .capRehearsal: trigger([.tetoEnsaio])
            case .enrollSigned: trigger(pre + [.initialize, .enroll, .state, .signedOk])
            case .none: break
            }
            }
        } else {
            // Sem configuração só as ações locais funcionam (D-19); as demais respondem ERRO com o motivo.
            let problem = configProblem ?? "ausente"
            runner = LabRunner(port: LabSdk(), log: log) { throw LabFailure(problem) }
            log.line("Configuração", "ERRO", problem + "; só as ações locais (D-19) funcionam")
        }
        refreshLog()
    }

    /// N coletas com todos os opt-ins do iOS (rasp, instrumentation, binaryIntegrity, iosRasp, bundleIntegrity: os do laboratório, para a política de estudo v2) na mesma linha que o Android escreve;
    /// o resultado vai ao console e a `Documents/rasp-clean.txt`. Só códigos fixos saem (`RaspCleanRun.lines`). Sem depurador anexado:
    /// com ele, `tracer_attached` é esperado e a corrida deixa de ser "limpa".
    private func runRaspCleanRuns(_ runs: Int, docs: URL) {
        let url = docs.appendingPathComponent("rasp-clean.txt")
        try? FileManager.default.removeItem(at: url)
        log.line("RASP limpo", "OK", "\(runs) coletas; saída em Documents/rasp-clean.txt")
        Task.detached {
            var all: [String] = []
            for i in 1...runs {
                let t0 = DispatchTime.now().uptimeNanoseconds
                let snapshot = SignalsCollector().snapshot(rasp: true, instrumentation: true, binaryIntegrity: true, iosRasp: true,
                                                                   bundleIntegrity: SentomaruBundleIntegrity.Expected(bundleId: Bundle.main.bundleIdentifier))
                let micros = Int((DispatchTime.now().uptimeNanoseconds - t0) / 1_000)
                let observations = snapshot.observations.map { (id: $0.capabilityId, state: $0.state.rawValue, indicators: $0.detail["indicators"], partial: $0.detail["partial"]) }
                all += RaspCleanRun.lines(run: i, observations: observations, micros: micros)
                if i < runs { try? await Task.sleep(nanoseconds: 200_000_000) }
            }
            let text = all.joined(separator: "\n") + "\n"
            try? text.write(to: url, atomically: true, encoding: .utf8)
            print(text); fflush(stdout)
            let summary = RaspCleanRun.summary(lines: all)
            await MainActor.run { [weak self] in
                for row in summary { self?.log.line(row.id, row.detected > 0 ? "DETECTADO" : "OK", "\(row.detected) DETECTED, \(row.unknown) UNKNOWN de \(row.total)") }
                self?.refreshLog()
            }
        }
    }

    private static let stamp: DateFormatter = { let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; f.locale = Locale(identifier: "en_US_POSIX"); return f }()

    private func loadConfig(docs: URL) -> LabConfig? {
        let candidates = [docs.appendingPathComponent("lab-config.json"), Bundle.main.url(forResource: "lab-config", withExtension: "json")].compactMap { $0 }
        guard let url = candidates.first(where: { FileManager.default.fileExists(atPath: $0.path) }), let text = try? String(contentsOf: url, encoding: .utf8)
        else { configProblem = "sem lab-config.json (veja o README)"; return nil }
        do { return try LabConfig.parse(text) } catch let e as LabFailure { configProblem = e.code; return nil } catch { configProblem = "invalido"; return nil }
    }

    private func buildScreen() {
        scroll.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor), scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor), scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        let column = UIStackView(); column.axis = .vertical; column.spacing = 6; column.translatesAutoresizingMaskIntoConstraints = false
        scroll.addSubview(column)
        NSLayoutConstraint.activate([
            column.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor, constant: 8),
            column.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -24),
            column.leadingAnchor.constraint(equalTo: scroll.frameLayoutGuide.leadingAnchor, constant: 8),
            column.trailingAnchor.constraint(equalTo: scroll.frameLayoutGuide.trailingAnchor, constant: -8),
        ])
        var tag = 0
        for group in LabGroup.allCases {
            let title = UILabel(); title.text = group.title; title.numberOfLines = 0
            title.textColor = UIColor(red: 0xB8 / 255, green: 0xCC / 255, blue: 0xF2 / 255, alpha: 1); title.font = .boldSystemFont(ofSize: 13)
            column.addArrangedSubview(title)
            let actions = LabAction.allCases.filter { $0.group == group }
            for i in stride(from: 0, to: actions.count, by: 2) {
                let row = UIStackView(); row.axis = .horizontal; row.spacing = 6; row.distribution = .fillEqually
                for a in actions[i..<min(i + 2, actions.count)] {
                    var cfg = UIButton.Configuration.filled(); cfg.title = a.label; cfg.titleLineBreakMode = .byWordWrapping
                    cfg.baseBackgroundColor = UIColor(red: 0x2A / 255, green: 0x6B / 255, blue: 1, alpha: 1)
                    let b = UIButton(configuration: cfg); b.tag = tag; actionsByTag[tag] = a; tag += 1
                    b.heightAnchor.constraint(greaterThanOrEqualToConstant: 52).isActive = true
                    b.addTarget(self, action: #selector(tapped(_:)), for: .touchUpInside)
                    buttons.append(b); row.addArrangedSubview(b)
                }
                column.addArrangedSubview(row)
            }
        }
        // Corridas limpas do RASP (sem lab-config.json, sem rede): o botão existe porque `devicectl` com argumento não alcança iOS 15.
        var raspCfg = UIButton.Configuration.filled(); raspCfg.title = "RASP limpo ×100 (sem configuração)"
        raspCfg.baseBackgroundColor = UIColor(red: 0x1F / 255, green: 0x7A / 255, blue: 0x4D / 255, alpha: 1)
        let raspButton = UIButton(configuration: raspCfg)
        raspButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 52).isActive = true
        raspButton.addTarget(self, action: #selector(raspTapped), for: .touchUpInside)
        column.addArrangedSubview(raspButton)
        // Plano 44 F4 (sem rede, sem configuração): confirmação protegida e assinatura v3 com Face ID, verificada no próprio aparelho.
        var f4Cfg = UIButton.Configuration.filled(); f4Cfg.title = "F4 confirmação protegida (sem rede)"
        f4Cfg.baseBackgroundColor = UIColor(red: 0x7A / 255, green: 0x4D / 255, blue: 0x1F / 255, alpha: 1)
        let f4Button = UIButton(configuration: f4Cfg)
        f4Button.heightAnchor.constraint(greaterThanOrEqualToConstant: 52).isActive = true
        f4Button.addTarget(self, action: #selector(f4Tapped), for: .touchUpInside)
        column.addArrangedSubview(f4Button)
        logLabel.numberOfLines = 0; logLabel.textColor = .white; logLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        column.addArrangedSubview(logLabel)
    }

    @objc private func raspTapped() {
        runRaspCleanRuns(RaspCleanRun.defaultRuns, docs: FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0])
    }

    @objc private func f4Tapped() {
        let log = self.log!
        Task { @MainActor [weak self] in
            guard let self else { return }
            let result = await LabF4.run(presenter: self)
            log.line("F4 confirmação", result.status, result.detail)
            self.refreshLog()
        }
    }

    @objc private func tapped(_ sender: UIButton) { if let a = actionsByTag[sender.tag] { trigger([a]) } }

    private func refreshLog() {
        logLabel.text = log.visible().joined(separator: "\n")
        view.layoutIfNeeded()
        let bottom = max(0, scroll.contentSize.height - scroll.bounds.height)
        scroll.setContentOffset(CGPoint(x: 0, y: bottom), animated: false)
    }

    private func triggerSteps(_ steps: [LabStep]) {
        guard let runner else { log.line("Botão", "ERRO", configProblem ?? "sem configuração"); return }
        buttons.forEach { $0.isEnabled = false }
        Task { [weak self] in
            for s in steps {
                switch s {
                case .action(let a): await runner.execute(a)
                case .wait(let n):
                    try? await Task.sleep(nanoseconds: UInt64(n) * 1_000_000_000)
                    self?.log.line("Espera", "OK", "\(n)s")
                }
            }
            self?.buttons.forEach { $0.isEnabled = true }
        }
    }

    private func trigger(_ actions: [LabAction]) {
        guard let runner else { log.line("Botão", "ERRO", configProblem ?? "sem configuração"); return }
        buttons.forEach { $0.isEnabled = false }
        Task { [weak self] in
            for a in actions { await runner.execute(a) }
            self?.buttons.forEach { $0.isEnabled = true }
        }
    }
}

@main
final class LabAppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        application.isIdleTimerDisabled = true
        return true
    }

    // iOS 27 exige o ciclo de vida por cenas; vale também no iOS 15 (UIScene existe desde o 13).
    func application(_ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let config = UISceneConfiguration(name: "Default", sessionRole: connectingSceneSession.role)
        config.delegateClass = LabSceneDelegate.self
        return config
    }
}

@objc(LabSceneDelegate)
final class LabSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        let splash = UIViewController()
        let splashView = SplashView(frame: window.bounds)
        splash.view = splashView
        window.rootViewController = splash
        window.makeKeyAndVisible()
        self.window = window
        splashView.onDone = { [weak self] in self?.window?.rootViewController = LabViewController() }
        splashView.start()
    }
}
