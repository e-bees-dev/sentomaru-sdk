import 'package:flutter/services.dart';

/// O que o lado nativo informa no lancamento: disparo sem toque e a pasta de arquivos do app (onde fica `lab.log`).
class LabLaunch {
  /// `labauto`: roteiro completo.
  final bool auto;

  /// `labpolicy`: roteiro completo e eventos das politicas.
  final bool policy;

  /// `labreset`: apaga o estado de inscricao antes (o Keychain do iOS sobrevive a desinstalacao).
  final bool reset;

  /// Pasta de arquivos do app (Android `filesDir`, iOS Documents), ou `null` sem canal nativo (testes, desktop).
  final String? filesDir;

  const LabLaunch({this.auto = false, this.policy = false, this.reset = false, this.filesDir});

  bool get any => auto || policy;
}

/// Ponte nativa do laboratorio (`MainActivity.kt`, `AppDelegate.swift`): tag no log do aparelho e argumentos de lancamento.
/// Android: extras do Intent `labauto` / `labpolicy`. iOS: argumentos `-labauto` / `-labpolicy`.
class LabNative {
  static const channelName = 'br.com.ebees.sentomaru.lab/native';
  static const _channel = MethodChannel(channelName);

  static Future<LabLaunch> launch() async {
    try {
      final map = await _channel.invokeMapMethod<String, Object?>('launchFlags');
      if (map == null) return const LabLaunch();
      return LabLaunch(auto: map['auto'] == true, policy: map['policy'] == true, reset: map['reset'] == true, filesDir: map['filesDir'] as String?);
    } on MissingPluginException {
      return const LabLaunch();
    } on PlatformException {
      return const LabLaunch();
    }
  }

  /// Escreve a linha no log do aparelho com a tag (`SentomaruLab` ou `SentomaruSmoke`).
  static void sink(String tag, String line) {
    _channel.invokeMethod<void>('log', {'tag': tag, 'line': line}).catchError((Object _) {});
  }
}
