import 'dart:math';

import 'package:flutter/material.dart';

/// Abertura do laboratorio, igual em todas as plataformas (docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 3):
/// gradiente `#060A1C` -> `#0C1D4A`, halo radial `#2A6BFF` (opacidade maxima 0,55) pulsando de leve, logo a 72% da
/// largura e 44% da altura (escala 0,94 -> 1,00 na entrada), legenda `#B8CCF2`, barra fina a 88% da altura.
/// Entrada 0,9 s, parada 1,6 s, saida 0,6 s; depois chama [onDone] (sem toque obrigatorio).
class LabSplash extends StatefulWidget {
  final VoidCallback onDone;
  final Duration fadeIn;
  final Duration hold;
  final Duration fadeOut;
  final String caption;

  const LabSplash({
    super.key,
    required this.onDone,
    this.fadeIn = const Duration(milliseconds: 900),
    this.hold = const Duration(milliseconds: 1600),
    this.fadeOut = const Duration(milliseconds: 600),
    this.caption = 'Laboratório de eventos · HML',
  });

  static const logoAsset = 'assets/lab/sentomaru-logo.png';

  @override
  State<LabSplash> createState() => _LabSplashState();
}

class _LabSplashState extends State<LabSplash> with SingleTickerProviderStateMixin {
  late final AnimationController _controller;

  Duration get _total => widget.fadeIn + widget.hold + widget.fadeOut;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: _total)
      ..addStatusListener((status) {
        if (status == AnimationStatus.completed) widget.onDone();
      })
      ..forward();
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  static double _ease(double x) {
    final c = x.clamp(0.0, 1.0);
    return c * c * (3 - 2 * c);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: AnimatedBuilder(
        animation: _controller,
        builder: (context, _) {
          final t = _controller.value * _total.inMilliseconds / 1000.0;
          final fadeIn = widget.fadeIn.inMilliseconds / 1000.0;
          final hold = widget.hold.inMilliseconds / 1000.0;
          final fadeOut = widget.fadeOut.inMilliseconds / 1000.0;
          final inT = _ease(t / fadeIn);
          final outT = 1 - _ease((t - fadeIn - hold) / fadeOut);
          final a = inT * outT;
          final scale = 0.94 + 0.06 * inT;
          final progress = _ease(t / (fadeIn + hold));
          return LayoutBuilder(
            builder: (context, box) {
              final w = box.maxWidth;
              final h = box.maxHeight;
              final logoW = w * 0.72;
              final cy = h * 0.44;
              final halo = logoW * 1.5;
              final pulse = 0.85 + 0.15 * sin(t * 1.6);
              return Opacity(
                opacity: outT.clamp(0.0, 1.0),
                child: Stack(
                  fit: StackFit.expand,
                  children: [
                    const DecoratedBox(
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: Alignment.topCenter,
                          end: Alignment.bottomCenter,
                          colors: [Color(0xFF060A1C), Color(0xFF0C1D4A)],
                        ),
                      ),
                    ),
                    Positioned(
                      left: w / 2 - halo / 2,
                      top: cy - halo / 2,
                      width: halo,
                      height: halo,
                      child: Opacity(
                        opacity: (a * pulse).clamp(0.0, 1.0),
                        child: const DecoratedBox(
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            gradient: RadialGradient(
                              colors: [Color(0x8C2A6BFF), Color(0x002A6BFF)], // opacidade maxima 0,55
                            ),
                          ),
                        ),
                      ),
                    ),
                    Positioned(
                      left: w / 2 - logoW / 2,
                      top: cy - (logoW / 3) / 2,
                      width: logoW,
                      child: Opacity(
                        opacity: a.clamp(0.0, 1.0),
                        child: Transform.scale(
                          scale: scale,
                          child: Image.asset(
                            LabSplash.logoAsset,
                            key: const Key('lab_logo'),
                            fit: BoxFit.fitWidth,
                            // Sem o logo, a abertura mostra so o gradiente e a legenda.
                            errorBuilder: (context, error, stack) => SizedBox(height: logoW / 3),
                          ),
                        ),
                      ),
                    ),
                    Positioned(
                      left: 0,
                      right: 0,
                      top: cy + logoW / 3 * 0.75,
                      child: Opacity(
                        opacity: (a * 0.85).clamp(0.0, 1.0),
                        child: Text(
                          widget.caption,
                          key: const Key('lab_caption'),
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            color: const Color(0xFFB8CCF2),
                            fontSize: max(14.0, h * 0.018),
                            decoration: TextDecoration.none,
                          ),
                        ),
                      ),
                    ),
                    Positioned(
                      left: w * 0.33,
                      width: w * 0.34,
                      top: h * 0.88,
                      height: max(3.0, h * 0.0035),
                      child: Opacity(
                        opacity: a.clamp(0.0, 1.0),
                        child: Stack(
                          children: [
                            const Positioned.fill(child: ColoredBox(color: Color(0x1FFFFFFF))),
                            Positioned.fill(
                              child: FractionallySizedBox(
                                alignment: Alignment.centerLeft,
                                widthFactor: progress.clamp(0.0, 1.0),
                                child: const ColoredBox(color: Color(0xFF4D9EFF)),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
              );
            },
          );
        },
      ),
    );
  }
}
