// Laboratorio de eventos do Flutter (docs/sdk/lab-eventos-especificacao-2026-11-18.md). NAO e o `main` do app
// (esse e lib/main.dart): compile com `-t lib/lab_main.dart`. So HML; a configuracao vem de
// `--dart-define-from-file=lab-config.json` (arquivo ignorado pelo Git) ou de `lab-config.json` na pasta de arquivos do app.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

import 'lab/lab_app.dart';
import 'lab/lab_config.dart';
import 'lab/lab_engine.dart';
import 'lab/lab_log.dart';
import 'lab/lab_native.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final launch = await LabNative.launch();
  final dir = launch.filesDir;
  File? logFile = dir == null ? null : File('$dir/lab.log');
  final log = LabLog(
    sink: LabNative.sink,
    file: logFile == null ? null : (line) => logFile.writeAsString('$line\n', mode: FileMode.append, flush: true),
  );

  LabEngine? engine;
  String? refusal;
  try {
    String? fileJson;
    if (dir != null) {
      final configFile = File('$dir/lab-config.json');
      if (configFile.existsSync()) fileJson = configFile.readAsStringSync();
    }
    final config = resolveLabConfig(LabConfig.buildDefines(), fileJson: fileJson);
    engine = LabEngine(config: config, client: SentomaruClient(), log: log);
    log.line('Laboratorio pronto. Comece por Inicializar (configuracao carregada, valores nao exibidos).');
  } on LabRefusal catch (e) {
    refusal = e.message;
  }
  runApp(LabApp(engine: engine, log: log, refusal: refusal, launch: launch));
}
