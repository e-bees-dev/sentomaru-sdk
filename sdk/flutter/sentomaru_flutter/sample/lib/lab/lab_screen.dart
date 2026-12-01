import 'package:flutter/material.dart';

import 'lab_buttons.dart';
import 'lab_engine.dart';
import 'lab_log.dart';

/// Tela de botoes: tres grupos, duas colunas, altura minima de toque de 52, e o log (ultimas 40 linhas) embaixo.
class LabScreen extends StatelessWidget {
  final LabEngine engine;
  final LabLog log;

  const LabScreen({super.key, required this.engine, required this.log});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF060A1C),
      appBar: AppBar(
        backgroundColor: const Color(0xFF0C1D4A),
        foregroundColor: Colors.white,
        title: const Text('Laboratório de eventos · HML', style: TextStyle(fontSize: 16)),
      ),
      body: SafeArea(
        child: ListenableBuilder(
          listenable: Listenable.merge([engine, log]),
          builder: (context, _) {
            return ListView(
              padding: const EdgeInsets.all(8),
              children: [
                for (final group in LabGroup.values) ...[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(4, 10, 4, 4),
                    child: Text(
                      group.title,
                      style: const TextStyle(color: Color(0xFFB8CCF2), fontWeight: FontWeight.bold),
                    ),
                  ),
                  _grid([
                    for (final b in labButtons)
                      if (b.group == group) b,
                  ]),
                ],
                const SizedBox(height: 8),
                Text(
                  engine.busy ? '<executando…>' : ' ',
                  key: const Key('lab_busy'),
                  style: const TextStyle(color: Color(0xFFB8CCF2)),
                ),
                SelectableText(
                  log.visible.join('\n'),
                  key: const Key('lab_log'),
                  style: const TextStyle(color: Colors.white, fontSize: 12, fontFamily: 'monospace'),
                ),
              ],
            );
          },
        ),
      ),
    );
  }

  Widget _grid(List<LabButton> buttons) {
    return Column(
      children: [
        for (var i = 0; i < buttons.length; i += 2)
          Row(
            children: [
              for (var j = i; j < i + 2; j++)
                Expanded(
                  child: j < buttons.length
                      ? Padding(
                          padding: const EdgeInsets.all(3),
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(minHeight: 52),
                            child: SizedBox(
                              width: double.infinity,
                              child: FilledButton(
                                key: Key('lab_btn_${buttons[j].id}'),
                                style: FilledButton.styleFrom(
                                  minimumSize: const Size(0, 52),
                                  backgroundColor: const Color(0xFF1E4FB8),
                                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
                                ),
                                onPressed: engine.busy ? null : () => pressLabButton(engine, buttons[j]),
                                child: Text(
                                  buttons[j].label,
                                  textAlign: TextAlign.center,
                                  style: const TextStyle(fontSize: 14),
                                ),
                              ),
                            ),
                          ),
                        )
                      : const SizedBox.shrink(),
                ),
            ],
          ),
      ],
    );
  }
}
