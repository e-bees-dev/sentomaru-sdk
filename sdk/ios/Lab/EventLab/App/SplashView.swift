import QuartzCore
import UIKit

/// Abertura do laboratório (especificação, seção 3): gradiente #060A1C→#0C1D4A, halo #2A6BFF (opacidade máx. 0,55) que pulsa
/// de leve, logo a 72% da largura centrado a 44% da altura (escala 0,94→1,00 na entrada), legenda #B8CCF2 e barra #4D9EFF
/// a 88% da altura (34% da largura). Entrada 0,9 s, parada 1,6 s, saída 0,6 s.
final class SplashView: UIView {
    private let fadeIn = 0.9, hold = 1.6, fadeOut = 0.6
    private let background = CAGradientLayer(), halo = CAGradientLayer()
    private let logo = UIImageView(), caption = UILabel(), track = UIView(), fill = UIView()
    private var link: CADisplayLink?
    private var startedAt: CFTimeInterval = 0
    var onDone: (() -> Void)?

    private static func color(_ hex: UInt32, _ alpha: CGFloat = 1) -> UIColor {
        UIColor(red: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255, blue: CGFloat(hex & 0xFF) / 255, alpha: alpha)
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        background.colors = [SplashView.color(0x060A1C).cgColor, SplashView.color(0x0C1D4A).cgColor]
        layer.addSublayer(background)
        halo.type = .radial
        halo.colors = [SplashView.color(0x2A6BFF, 0.55).cgColor, SplashView.color(0x2A6BFF, 0).cgColor]
        halo.startPoint = CGPoint(x: 0.5, y: 0.5); halo.endPoint = CGPoint(x: 1, y: 1)
        layer.addSublayer(halo)
        logo.image = UIImage(named: "sentomaru-logo") ?? UIImage(contentsOfFile: Bundle.main.path(forResource: "sentomaru-logo", ofType: "png") ?? "")
        logo.contentMode = .scaleAspectFit
        addSubview(logo)
        caption.text = "Laboratório de eventos · HML"
        caption.textColor = SplashView.color(0xB8CCF2); caption.textAlignment = .center
        caption.font = .systemFont(ofSize: max(14, frame.height * 0.018))
        addSubview(caption)
        track.backgroundColor = UIColor.white.withAlphaComponent(0.12); fill.backgroundColor = SplashView.color(0x4D9EFF)
        addSubview(track); addSubview(fill)
        autoresizingMask = [.flexibleWidth, .flexibleHeight]
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) não é usado") }

    func start() {
        startedAt = CACurrentMediaTime()
        let l = CADisplayLink(target: self, selector: #selector(tick)); l.add(to: .main, forMode: .common); link = l
    }

    private func ease(_ x: Double) -> Double { let c = min(max(x, 0), 1); return c * c * (3 - 2 * c) }

    override func layoutSubviews() { super.layoutSubviews(); tick() }

    @objc private func tick() {
        let t = startedAt == 0 ? 0 : CACurrentMediaTime() - startedAt
        let w = bounds.width, h = bounds.height
        let inT = ease(t / fadeIn), outT = 1 - ease((t - fadeIn - hold) / fadeOut), a = inT * outT
        CATransaction.begin(); CATransaction.setDisableActions(true)
        background.frame = bounds; background.opacity = Float(outT)
        let lw = w * 0.72, aspect = (logo.image.map { $0.size.height / max($0.size.width, 1) }) ?? (1.0 / 3.0), lh = lw * aspect
        let cx = w / 2, cy = h * 0.44
        let hs = lw * 1.5
        halo.frame = CGRect(x: cx - hs / 2, y: cy - hs / 2, width: hs, height: hs)
        halo.opacity = Float(a * (0.85 + 0.15 * sin(t * 1.6)))
        CATransaction.commit()
        logo.bounds = CGRect(x: 0, y: 0, width: lw, height: lh); logo.center = CGPoint(x: cx, y: cy)
        let s = CGFloat(0.94 + 0.06 * inT)
        logo.transform = CGAffineTransform(scaleX: s, y: s); logo.alpha = CGFloat(a)
        caption.frame = CGRect(x: 0, y: cy + lh * 0.75, width: w, height: h * 0.05); caption.alpha = CGFloat(a * 0.85)
        let bw = w * 0.34, bh = max(3, h * 0.0035), bx = (w - bw) / 2, by = h * 0.88
        track.frame = CGRect(x: bx, y: by, width: bw, height: bh); track.alpha = CGFloat(a)
        fill.frame = CGRect(x: bx, y: by, width: bw * CGFloat(ease(min(1, t / (fadeIn + hold)))), height: bh); fill.alpha = CGFloat(a)
        if t >= fadeIn + hold + fadeOut, link != nil {
            link?.invalidate(); link = nil
            onDone?()
        }
    }
}
