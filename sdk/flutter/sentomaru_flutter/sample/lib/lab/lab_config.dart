import 'package:sentomaru_flutter/sentomaru_flutter.dart';

/// Recusa do laboratorio (ambiente que nao e hml, campo ausente, URL fora do host): aparece na tela e no log.
class LabRefusal implements Exception {
  final String message;
  const LabRefusal(this.message);
  @override
  String toString() => 'LabRefusal: $message';
}

/// Configuracao do laboratorio (docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 4).
///
/// Os valores NAO ficam no repositorio: vem de `--dart-define-from-file=lab-config.json` (arquivo ignorado pelo Git) ou
/// de um `lab-config.json` na pasta de arquivos do app. O repositorio traz so `lab-config.example.json`.
class LabConfig {
  static const requiredEnvironment = 'hml';
  static const defaultOperation = 'lab_basica';

  final String organization;
  final String app;
  final String environment;
  final String enrollmentUrl;
  final String allowedHost;
  final String challengeUrl;
  final String labBase;
  final String demoUser;
  final String operation;
  final String signedUrl;

  /// Opcional. `true` pede `requiresHardware` no enroll (Android). Padrao: false, como o plugin.
  final bool requiresHardware;

  /// Opcional. SHA-256 (hex) do certificado que assina este APK: faz os sinais normais levarem o digest real, como no
  /// lab nativo. Sem ele, com a regra de app trocado ativa, E06/E07 dao 401 challenge-required. So o E05 usa o digest zerado.
  final String expectedSignerDigest;

  const LabConfig({
    required this.organization,
    required this.app,
    required this.environment,
    required this.enrollmentUrl,
    required this.allowedHost,
    required this.challengeUrl,
    required this.labBase,
    this.demoUser = 'lab',
    this.operation = defaultOperation,
    required this.signedUrl,
    this.requiresHardware = false,
    this.expectedSignerDigest = '',
  });

  static const fieldNames = <String>[
    'organization',
    'app',
    'environment',
    'enrollmentUrl',
    'allowedHost',
    'challengeUrl',
    'labBase',
    'demoUser',
    'operation',
    'signedUrl',
    'requiresHardware',
    'expectedSignerDigest',
  ];

  /// Os valores passados em tempo de build (`--dart-define-from-file`). Campo ausente = texto vazio.
  static Map<String, String> buildDefines() => const {
    'organization': String.fromEnvironment('organization'),
    'app': String.fromEnvironment('app'),
    'environment': String.fromEnvironment('environment'),
    'enrollmentUrl': String.fromEnvironment('enrollmentUrl'),
    'allowedHost': String.fromEnvironment('allowedHost'),
    'challengeUrl': String.fromEnvironment('challengeUrl'),
    'labBase': String.fromEnvironment('labBase'),
    'demoUser': String.fromEnvironment('demoUser'),
    'operation': String.fromEnvironment('operation'),
    'signedUrl': String.fromEnvironment('signedUrl'),
    'requiresHardware': String.fromEnvironment('requiresHardware'),
    'expectedSignerDigest': String.fromEnvironment('expectedSignerDigest'),
  };

  /// Monta e VALIDA. Qualquer problema vira [LabRefusal] (sem repetir o valor recebido).
  factory LabConfig.fromMap(Map<String, Object?> map) {
    String text(String key) {
      final v = map[key];
      return v is String ? v.trim() : '';
    }

    final missing = [
      for (final k in const [
        'organization',
        'app',
        'environment',
        'enrollmentUrl',
        'allowedHost',
        'challengeUrl',
        'labBase',
      ])
        if (text(k).isEmpty) k,
    ];
    if (missing.isNotEmpty) throw LabRefusal('configuracao incompleta: faltam ${missing.join(', ')}');

    final environment = text('environment');
    // Regra do laboratorio: so HML. Qualquer outro ambiente e recusado antes de criar o SDK.
    if (environment != requiredEnvironment) {
      throw const LabRefusal('RECUSADO: o laboratorio so roda em hml');
    }

    final labBase = text('labBase');
    final config = LabConfig(
      organization: text('organization'),
      app: text('app'),
      environment: environment,
      enrollmentUrl: text('enrollmentUrl'),
      allowedHost: text('allowedHost'),
      challengeUrl: text('challengeUrl'),
      labBase: labBase,
      demoUser: text('demoUser').isEmpty ? 'lab' : text('demoUser'),
      operation: text('operation').isEmpty ? defaultOperation : text('operation'),
      // Sem signedUrl, o POST assinado vai para uma rota que o backend de exemplo tem: /lab/basica.
      signedUrl: text('signedUrl').isEmpty ? '$labBase/basica' : text('signedUrl'),
      requiresHardware: text('requiresHardware') == 'true' || map['requiresHardware'] == true,
      expectedSignerDigest: text('expectedSignerDigest').toLowerCase(),
    );
    if (config.expectedSignerDigest.isNotEmpty && !RegExp(r'^[0-9a-f]{64}$').hasMatch(config.expectedSignerDigest)) {
      throw const LabRefusal('expectedSignerDigest precisa ser SHA-256 em hexadecimal (64 caracteres)');
    }
    config._checkUrls();
    return config;
  }

  void _checkUrls() {
    for (final entry in {
      'enrollmentUrl': enrollmentUrl,
      'challengeUrl': challengeUrl,
      'labBase': labBase,
      'signedUrl': signedUrl,
    }.entries) {
      final uri = Uri.tryParse(entry.value);
      if (uri == null || uri.scheme != 'https' || uri.host != allowedHost || uri.userInfo.isNotEmpty) {
        throw LabRefusal('${entry.key} precisa ser https no host allowedHost');
      }
    }
  }

  /// `enrollmentUrl` sem o final `/installations`: base das rotas de sessao e reatestacao.
  String get baseUrl => enrollmentUrl.endsWith('/installations')
      ? enrollmentUrl.substring(0, enrollmentUrl.length - '/installations'.length)
      : enrollmentUrl;

  /// A configuracao do SDK, com renovacao e reatestacao derivadas da `enrollmentUrl`.
  SentomaruConfig toSdkConfig() => SentomaruConfig(
    organization: organization,
    app: app,
    environment: environment,
    enrollmentUrl: enrollmentUrl,
    allowedHosts: {allowedHost},
    renewalUrl: '$baseUrl/sessions',
    reattestation: SentomaruReattestationConfig(
      challengeUrl: '$baseUrl/reattestations/challenges',
      submitUrl: '$baseUrl/reattestations',
      minInterval: const Duration(seconds: 60),
    ),
  );
}
