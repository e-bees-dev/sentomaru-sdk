// Sonda do RASP no Flutter (so laboratorio, so emulador; D-05d): NAO e o `main` do app, compile com `-t lib/rasp_probe_main.dart`.
// Coleta `collectSignalsSnapshot(rasp: true)` 20 vezes e escreve no logcat (tag SentomaruRaspProbe) UMA linha JSON por fase com a
// contagem de estados e de detalhes (`chave=valor`) de cada uma das seis capacidades D-05, o mesmo formato do teste instrumentado
// do app de laboratorio nativo. A fase `first` roda no inicio; a fase `second` roda quando o runner cria o arquivo `go-second` na
// pasta de arquivos do app (o depurador ja anexado). Sem rede, sem inscricao, sem segredo.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

import 'lab/lab_native.dart';

const _tag = 'SentomaruRaspProbe';
const _rounds = 20;
// Coletas descartadas antes da primeira fase: a primeira coleta de um build debug (JIT) estoura o prazo dos detectores e o estado
// vira UNKNOWN `timeout=skipped`, como na coleta fria do app nativo; o teste instrumentado nativo tambem aquece.
const _warmup = 60;
// Pausa entre coletas: o build debug (JIT) a toda velocidade faz os detectores estourarem o orcamento de tempo; os valores de
// producao (prazo 100 ms, orcamentos 25/10 ms) nao mudam, so o ritmo da sonda.
const _pause = Duration(milliseconds: 400);
const _ids = [
  'debugger_attached', 'app_debuggable', 'dev_settings_enabled', 'root_artifacts', 'emulator_indicated', 'hook_framework_java',
];

Future<void> _phase(SentomaruClient client, String name, {int warmup = 0}) async {
  for (var i = 0; i < warmup; i++) {
    await client.collectSignalsSnapshot(rasp: true);
    await Future<void>.delayed(_pause);
  }
  final states = <String, Map<String, int>>{for (final id in _ids) id: {}};
  final details = <String, Map<String, int>>{for (final id in _ids) id: {}};
  for (var i = 0; i < _rounds; i++) {
    final snapshot = await client.collectSignalsSnapshot(rasp: true);
    await Future<void>.delayed(_pause);
    for (final o in snapshot.observations) {
      if (!states.containsKey(o.capabilityId)) continue;
      final state = o.state.name.replaceAllMapped(RegExp('[A-Z]'), (m) => '_${m[0]}').toUpperCase();
      states[o.capabilityId]![state] = (states[o.capabilityId]![state] ?? 0) + 1;
      for (final e in o.data.entries) {
        final pair = '${e.key}=${e.value}';
        details[o.capabilityId]![pair] = (details[o.capabilityId]![pair] ?? 0) + 1;
      }
    }
  }
  LabNative.sink(_tag, jsonEncode({'phase': name, 'rounds': _rounds, 'states': states, 'details': details}));
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const SizedBox.shrink());
  final launch = await LabNative.launch();
  final client = SentomaruClient();
  await _phase(client, 'first', warmup: _warmup);
  final dir = launch.filesDir;
  if (dir == null) return;
  final go = File('$dir/go-second');
  for (var i = 0; i < 1200 && !go.existsSync(); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  // the frida scenario (D-05d-11) also creates `go-warm`: the same warm-up before the measured rounds, because the agent's first hooked calls are slow.
  if (go.existsSync()) await _phase(client, 'second', warmup: File('$dir/go-warm').existsSync() ? _warmup : 0);
}
