import 'dart:convert';

import 'package:flutter/material.dart';

import 'lab_config.dart';
import 'lab_engine.dart';
import 'lab_log.dart';
import 'lab_native.dart';
import 'lab_screen.dart';
import 'lab_splash.dart';

/// Junta os valores de build (`--dart-define-from-file`) com o `lab-config.json` da pasta de arquivos do app, se houver
/// (o arquivo vence). Devolve a [LabConfig] ja validada ou lanca [LabRefusal].
LabConfig resolveLabConfig(Map<String, String> buildDefines, {String? fileJson}) {
  final merged = <String, Object?>{
    for (final e in buildDefines.entries)
      if (e.value.isNotEmpty) e.key: e.value,
  };
  if (fileJson != null && fileJson.trim().isNotEmpty) {
    final Object? decoded;
    try {
      decoded = jsonDecode(fileJson);
    } catch (_) {
      throw const LabRefusal('lab-config.json invalido (nao e JSON)');
    }
    if (decoded is! Map) throw const LabRefusal('lab-config.json invalido (nao e um objeto)');
    for (final e in decoded.entries) {
      if (e.key is String && LabConfig.fieldNames.contains(e.key)) merged[e.key as String] = e.value;
    }
  }
  return LabConfig.fromMap(merged);
}

/// O app do laboratorio: abertura com o logo e depois a tela de botoes. Sem [engine] (configuracao recusada) mostra a
/// recusa na tela. [launch] liga o disparo sem toque (`labauto` / `labpolicy`) assim que a tela de botoes abre.
class LabApp extends StatefulWidget {
  final LabEngine? engine;
  final LabLog log;
  final String? refusal;
  final LabLaunch launch;
  final bool skipSplash;

  const LabApp({
    super.key,
    required this.engine,
    required this.log,
    this.refusal,
    this.launch = const LabLaunch(),
    this.skipSplash = false,
  });

  @override
  State<LabApp> createState() => _LabAppState();
}

class _LabAppState extends State<LabApp> {
  late bool _splash = !widget.skipSplash;
  bool _launched = false;

  @override
  void initState() {
    super.initState();
    if (widget.refusal != null) widget.log.line('Configuracao RECUSADO ${widget.refusal}');
    if (!_splash) _afterSplash();
  }

  void _afterSplash() {
    if (_launched) return;
    _launched = true;
    final engine = widget.engine;
    if (engine == null || !widget.launch.any) return;
    // Sem toque: roteiro completo (labauto) ou roteiro e eventos das politicas (labpolicy).
    Future<void>.microtask(() => engine.runLaunch(auto: widget.launch.auto, policy: widget.launch.policy, reset: widget.launch.reset));
  }

  @override
  Widget build(BuildContext context) {
    final engine = widget.engine;
    Widget home;
    if (_splash) {
      home = LabSplash(
        onDone: () {
          setState(() => _splash = false);
          _afterSplash();
        },
      );
    } else if (engine == null) {
      home = Scaffold(
        backgroundColor: const Color(0xFF060A1C),
        body: SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Text(
              widget.refusal ?? 'Laboratório sem configuração.',
              key: const Key('lab_refusal'),
              style: const TextStyle(color: Colors.white, fontSize: 16),
            ),
          ),
        ),
      );
    } else {
      home = LabScreen(engine: engine, log: widget.log);
    }
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: ThemeData(brightness: Brightness.dark, useMaterial3: true),
      home: home,
    );
  }
}
