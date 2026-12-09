import 'refusal.dart';
import 'refusal_table.g.dart';

/// #638: the texts shown for a refusal. pt-BR for `pt*`, English otherwise; any text can be replaced.
class SentomaruStrings {
  const SentomaruStrings({this.locale = 'pt-BR', this.overrides = const {}, this.labelOverrides = const {}});

  final String locale;

  /// The app's own text for a type.
  final Map<SentomaruRefusalType, String> overrides;

  /// The app's own button and screen labels, by the keys of [label].
  final Map<String, String> labelOverrides;

  bool get _pt => locale.toLowerCase().startsWith('pt');

  String message(SentomaruRefusal refusal) => forType(refusal.type, challengeKind: refusal.challengeKind);

  String forType(SentomaruRefusalType type, {String? challengeKind}) {
    final own = overrides[type];
    if (own != null && own.trim().isNotEmpty) return own;
    final texts = _pt ? gateRefusalTextsPt : gateRefusalTextsEn;
    return (type == SentomaruRefusalType.challenge ? texts['challenge:$challengeKind'] : null) ?? texts[type.name]!;
  }

  static const Map<String, (String, String)> _labels = {
    'supportCode': ('Código de suporte', 'Support code'),
    'copy': ('Copiar dados para o suporte', 'Copy details for support'),
    'copied': ('Dados copiados', 'Details copied'),
    'retry': ('Tentar novamente', 'Try again'),
    'signOut': ('Sair da conta', 'Sign out'),
    'close': ('Fechar', 'Close'),
    'cancel': ('Cancelar', 'Cancel'),
    'confirmBiometric': ('Confirmar com biometria', 'Confirm with biometrics'),
    'confirmTitle': ('Confirme que é você', 'Confirm it is you'),
    'suspendedTitle': ('Aparelho suspenso', 'Device suspended'),
    'blockedTitle': ('Não foi possível liberar o app', 'The app could not be unlocked'),
    'refusedTitle': ('Ação não concluída', 'Action not completed'),
    'retryFrom': ('Tente de novo a partir de', 'Try again after'),
    'validating': ('Validando o aparelho…', 'Validating the device…'),
  };

  String label(String key) => labelOverrides[key] ?? (_pt ? _labels[key]!.$1 : _labels[key]!.$2);
}
