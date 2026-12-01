import 'dart:convert';
import 'dart:io' show Platform;
import 'dart:math';

import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

import 'lab_config.dart';
import 'lab_log.dart';

/// Ultima requisicao assinada que o laboratorio mandou (cabecalhos e corpo), para o "corpo adulterado" e o "replay".
/// So vive na memoria; nunca vai ao log (o log mostra so os NOMES dos cabecalhos).
class _Captured {
  final Map<String, String> headers;
  final Uint8List body;
  const _Captured(this.headers, this.body);
}

/// Resultado de um POST do laboratorio: o status HTTP e o `code` curto que o corpo da resposta trouxe (se trouxe).
class LabHttpResult {
  final int status;
  final String? code;
  const LabHttpResult(this.status, this.code);

  bool get accepted => status >= 200 && status < 300;

  @override
  String toString() => 'HTTP $status${code == null ? '' : ' [$code]'}';
}

/// Falha do ambiente (rede, desafio recusado): para o roteiro das politicas.
class LabEnvironmentFailure implements Exception {
  final String detail;
  const LabEnvironmentFailure(this.detail);
  @override
  String toString() => detail;
}

/// O laboratorio: cada metodo publico e um botao. Registra so NOMES e RESULTADOS: nunca valor de sinal, `sessionId`,
/// chave, assinatura, cabecalho assinado, desafio ou token.
///
/// As requisicoes assinadas passam pelo caminho real do Flutter (Dio + `addSentomaru`). Os sinais do aparelho vao em
/// `x-sentomaru-signals` pelo `extra['sentomaru_signals']` que o interceptor ja assina; o laboratorio nao monta o
/// cabecalho a mao.
class LabEngine extends ChangeNotifier {
  LabEngine({required this.config, required this.client, required this.log, HttpClientAdapter? adapter, Random? random})
    : _random = random ?? Random.secure() {
    for (final dio in [_signedDio, _plainDio]) {
      dio.options = BaseOptions(
        validateStatus: (_) => true,
        responseType: ResponseType.plain,
        connectTimeout: const Duration(seconds: 20),
        receiveTimeout: const Duration(seconds: 30),
      );
      if (adapter != null) dio.httpClientAdapter = adapter;
    }
    _signedDio.addSentomaru(client);
    // Depois do interceptor do Sentomaru: ve os cabecalhos ja assinados e o corpo congelado.
    _signedDio.interceptors.add(
      InterceptorsWrapper(
        onRequest: (options, handler) {
          if (options.extra['lab_capture'] == true) {
            final data = options.data;
            _captured = _Captured({
              for (final e in options.headers.entries) e.key: '${e.value}',
            }, data is Uint8List ? data : Uint8List.fromList(data is List<int> ? data : const <int>[]));
          }
          handler.next(options);
        },
      ),
    );
  }

  final LabConfig config;
  final SentomaruClient client;
  final LabLog log;
  final Random _random;
  final Dio _signedDio = Dio();
  final Dio _plainDio = Dio();

  _Captured? _captured;
  int _depth = 0;
  bool _environmentFailed = false;

  bool get busy => _depth > 0;

  void _enter() {
    _depth++;
    notifyListeners();
  }

  void _exit() {
    _depth--;
    notifyListeners();
  }

  /// Roda um botao: marca ocupado, registra o resultado de erro e nunca deixa uma excecao escapar.
  Future<void> run(String name, Future<void> Function() action) async {
    _enter();
    try {
      await action();
    } catch (e) {
      log.line('$name ${describeError(e)}');
    } finally {
      _exit();
    }
  }

  /// `ERRO <codigo> [detalhe curto]` para qualquer excecao. Nunca o texto inteiro de uma resposta.
  static String describeError(Object e) {
    final inner = (e is DioException && e.error != null) ? e.error! : e;
    if (inner is SentomaruException) {
      final message = inner.message.length > 120 ? inner.message.substring(0, 120) : inner.message;
      final server = inner.serverCode;
      final reason = inner.attestationReason; // L18: motivo do 422 hardware-not-proven, token limitado
      // O enum nao nomeia todo codigo da plataforma (KeyUnavailable, StorageUnavailable, InvalidArgument...): sem o token
      // nativo o log diria so "unknown". O token e estavel e nunca texto livre (SentomaruException so o guarda assim).
      final native = inner.code == SentomaruErrorCode.unknown ? inner.nativeCode : null;
      // Bloqueio ao usuario (sdk-user-message-v1), tambem para o codigo que o enum nao nomeia: so o fato, nunca o texto.
      final blocks =
          inner.userMessage(locale: 'en') != null ||
          (native != null && SentomaruUserMessage.forCode(native, locale: 'en') != null);
      return 'ERRO ${inner.code.name}${native == null ? '' : ' [$native]'}${server == null ? '' : ' $server'}${reason == null ? '' : ' attestation-reason=$reason'}${blocks ? ' (bloqueio ao usuario)' : ''} $message'
          .trim();
    }
    if (inner is LabRefusal) return 'RECUSADO ${inner.message}';
    if (inner is LabEnvironmentFailure) return 'ERRO ambiente ${inner.detail}';
    if (e is DioException) return 'ERRO rede ${e.type.name}';
    return 'ERRO ${inner.runtimeType}';
  }

  // ---- Ciclo de vida -----------------------------------------------------------------------------------------------

  Future<void> initialize() async {
    // Regra do laboratorio: so HML. Qualquer outro ambiente e recusado aqui, antes de chamar o SDK.
    if (config.environment != LabConfig.requiredEnvironment) {
      log.line('Inicializar RECUSADO o laboratorio so roda em hml');
      throw const LabRefusal('ambiente diferente de hml');
    }
    await client.initialize(config.toSdkConfig());
    log.line('Inicializar OK ambiente flutter/${Platform.operatingSystem} ${_osVersion()}');
  }

  /// So o numero da versao do SO ("Version 27.2 (Build ...)" no iOS, versao do kernel no Android): nada que identifique o aparelho.
  static String _osVersion() {
    final m = RegExp(r'\d+(?:\.\d+)*').firstMatch(Platform.operatingSystemVersion);
    return m?.group(0) ?? 'desconhecida';
  }

  Future<void> state() async {
    final state = await client.state();
    final why = await client.reenrollmentReason();
    log.line('Estado OK ${state.name}${why == null ? '' : ' (motivo de re-inscricao: ${why.name})'}');
  }

  Future<void> enroll() async {
    if (await client.state() == InstallationState.enrolled) {
      log.line(
        'Enroll: ja inscrito. Um desafio novo com a inscricao guardada e recusado (EnrollmentRequired): use Resetar antes',
      );
    }
    final grant = await client.enroll(await _fetchChallenge(), requiresHardware: config.requiresHardware);
    log.line(
      'Enroll OK campos: ${grant.toMap().keys.join(',')} | requiresHardware=${config.requiresHardware} '
      'hardwareStatus=${grant.hardwareStatus} attestationStatus=${grant.attestationStatus} '
      'so=${Platform.operatingSystem} ${_osVersion()}',
    );
  }

  Future<void> rotate() async {
    final grant = await client.rotate(await _fetchChallenge());
    log.line('Rotacionar chave OK campos: ${grant.toMap().keys.join(',')}');
  }

  Future<void> renewSession() async {
    await client.renewSession();
    log.line('Renovar sessao OK');
  }

  Future<void> reattestationDue() async {
    final due = await client.reattestationDue();
    log.line('Reatestacao devida? OK $due');
  }

  Future<void> reset() async {
    await client.reset();
    log.line('Resetar OK (o proximo enroll cria identidade nova)');
  }

  /// Inicializa e inscreve sozinho se preciso (usado pelo roteiro das politicas e pelo disparo sem toque).
  Future<void> ensureReady() async {
    if (!client.isInitialized) {
      log.line('(inicializando sozinho)');
      await initialize();
    }
    if (await client.state() != InstallationState.enrolled) {
      log.line('(inscrevendo sozinho)');
      await enroll();
    }
  }

  // ---- Sinais do aparelho ------------------------------------------------------------------------------------------

  Future<void> collectSignals() async {
    final list = await client.collectSignals();
    log.line('Coletar sinais OK ${list.length} sinal(is)');
  }

  Future<void> snapshotRasp() async {
    final s = await client.collectSignalsSnapshot(rasp: true);
    log.line('Snapshot com RASP OK ${s.observations.length} observacao(oes)');
  }

  Future<void> snapshotWrongSigner() async {
    final s = await client.collectSignalsSnapshot(rasp: true, appIntegrity: _wrongSigner());
    // O repack e o `app_signer_mismatch` (compara com a lista dada, aqui errada de proposito). `app_signing_digest` so diz que
    // um certificado foi lido (DETECTED em qualquer APK assinado) e nao compara com nada.
    final mismatch = s.observations.where((o) => o.capabilityId == 'app_signer_mismatch').map((o) => o.state.name);
    log.line(
      'Snapshot com assinatura do app trocada OK ${s.observations.length} observacao(oes); app_signer_mismatch=${mismatch.isEmpty ? 'ausente' : mismatch.first} (Android: detected com a lista errada; iOS: ausente, o sinal nao existe no iOS)',
    );
  }

  AppIntegritySignals? _ownSigner() => config.expectedSignerDigest.isEmpty
      ? null
      : AppIntegritySignals(expectedSignerDigests: [config.expectedSignerDigest]);

  AppIntegritySignals _wrongSigner() => AppIntegritySignals(expectedSignerDigests: [List.filled(64, '0').join()]);

  // ---- Requisicoes assinadas ---------------------------------------------------------------------------------------

  Future<void> signedOk() async {
    final r = await _signedPost(config.signedUrl, '{"lab":"ok"}', config.operation, capture: true);
    log.line('POST assinado valido $r (cabecalhos: ${_capturedHeaderNames()})');
  }

  Future<void> tamper() async {
    final c = _captured;
    if (c == null) {
      log.line('Corpo adulterado ERRO sem-base rode antes o POST assinado valido');
      return;
    }
    final r = await _plainPost(config.signedUrl, utf8.encode('{"lab":"ADULTERADO"}'), c.headers);
    log.line('Corpo adulterado apos assinar $r (esperado: recusa, assinatura invalida)');
  }

  Future<void> replay() async {
    final c = _captured;
    if (c == null) {
      log.line('Repetir a mesma requisicao ERRO sem-base rode antes o POST assinado valido');
      return;
    }
    final r = await _plainPost(config.signedUrl, c.body, c.headers);
    log.line('Repetir a mesma requisicao $r (esperado: recusa por repeticao)');
  }

  Future<void> burst() async {
    final (ok, refused) = await _burst(config.signedUrl, config.operation);
    log.line('Rajada de 20 assinadas OK $ok aceitas, $refused recusadas');
  }

  Future<void> wrongHost() async {
    try {
      await _signedPost('https://example.com/lab', '{}', config.operation);
      log.line('Assinar para outro host ERRO inesperado assinou e enviou (esperado: o SDK recusa antes de assinar)');
    } on DioException catch (e) {
      final inner = e.error;
      if (inner is SentomaruException) {
        log.line('Assinar para outro host ERRO ${inner.code.name} (esperado: o SDK recusa antes de assinar)');
      } else {
        rethrow;
      }
    }
  }

  // ---- Roteiro completo --------------------------------------------------------------------------------------------

  /// Na ordem do contrato; o servidor decide as recusas esperadas.
  Future<void> runAll() async {
    final steps = <(String, Future<void> Function())>[
      ('Inicializar', initialize),
      ('Estado', state),
      ('Enroll', enroll),
      ('Estado', state),
      ('Coletar sinais', collectSignals),
      ('Snapshot com RASP', snapshotRasp),
      ('Snapshot com assinatura trocada', snapshotWrongSigner),
      ('Renovar sessao', renewSession),
      ('Reatestacao devida?', reattestationDue),
      ('POST assinado valido', signedOk),
      ('Corpo adulterado', tamper),
      ('Repetir a mesma requisicao', replay),
      ('Rajada de 20', burst),
      ('Assinar para outro host', wrongHost),
      ('Rotacionar chave', rotate),
    ];
    _enter();
    try {
      final from = log.all.length;
      for (final (name, action) in steps) {
        await run(name, action);
      }
      final (outcome, detail) = log.summarySince(from);
      log.line('ROTEIRO COMPLETO $outcome $detail');
    } finally {
      _exit();
    }
  }

  /// Disparo sem toque: `labauto` = roteiro completo; `labpolicy` = roteiro e eventos das politicas.
  Future<void> runLaunch({required bool auto, required bool policy, bool reset = false}) async {
    if (!auto && !policy) return;
    // Sessao descartada pelo plugin (renovacao esgotada ou revogada): o enroll so volta depois de apagar o estado.
    try {
      await initialize();
      if (reset || await client.state() == InstallationState.enrollmentRequired) await this.reset();
    } on Object catch (e) {
      log.line('Estado inicial nao lido: ${describeError(e)}');
    }
    if (policy) {
      await runAll();
      await runPolicyEvents();
    } else if (auto) {
      await runAll();
    }
  }

  // ---- Eventos das politicas (E01 a E15) ---------------------------------------------------------------------------

  Future<void> _event(String id, String what, String expected, Future<String> Function() action) async {
    String got;
    try {
      got = await action();
    } catch (e) {
      got = describeError(e);
      if (_isEnvironmentFailure(e)) _environmentFailed = true;
    }
    log.line('$id $what $got (esperado: $expected)');
  }

  /// Falha de ambiente (e nao decisao do servidor): o teste automatico para nela.
  static bool _isEnvironmentFailure(Object e) {
    final inner = (e is DioException && e.error != null) ? e.error! : e;
    if (inner is LabEnvironmentFailure || inner is LabRefusal) return true;
    if (inner is SentomaruException) {
      return const {
        SentomaruErrorCode.notInitialized,
        SentomaruErrorCode.configurationError,
        SentomaruErrorCode.networkUnavailable,
        SentomaruErrorCode.notEnrolled,
        SentomaruErrorCode.enrollmentRequired,
        SentomaruErrorCode.keyInvalidated,
        SentomaruErrorCode.serverRejected,
        SentomaruErrorCode.channelError,
      }.contains(inner.code);
    }
    return e is DioException;
  }

  Future<void> runPolicyEvents() async {
    _environmentFailed = false;
    _enter();
    try {
      log.line('== EVENTOS DAS POLITICAS: confira cada um no Console de HML (Confianca / Politicas) ==');
      try {
        await ensureReady();
      } catch (e) {
        log.line('ABORTADO falha de ambiente antes do E01: ${describeError(e)}');
        return;
      }
      final events = <(String, String, String, Future<String> Function())>[
        (
          'E01',
          'sem prova em operacao ZeroTrust',
          '401 proof-required',
          () async => '${await _unsignedPost('basica', 'lab_basica')}',
        ),
        (
          'E02',
          'telemetria sem prova (Observe)',
          '200, registrada como desprotegida',
          () async => '${await _unsignedPost('observar', 'lab_observar')}',
        ),
        (
          'E03',
          'assinada valida, sem sinais',
          '200 (allow) ou regra que exige sinais',
          () async => '${await _labPost('basica', 'lab_basica')}',
        ),
        (
          'E04',
          'assinada com sinais RASP',
          '200 em aparelho saudavel; deny se root/debug/emulador',
          () async => '${await _labPost('basica', 'lab_basica', signals: true)}',
        ),
        (
          'E05',
          'assinatura do app trocada nos sinais (repack)',
          defaultTargetPlatform == TargetPlatform.iOS
              ? '200 no iOS (app_signing_digest e sempre UNSUPPORTED)'
              : '403 APP_SIGNING_DIGEST_MISMATCH no Android com a politica do lab (rule_deny_app_mismatch casa app_signer_mismatch=DETECTED, D-12c); 200 sem essa regra',
          () async => '${await _labPost('basica', 'lab_basica', signals: true, wrongSigner: true)}',
        ),
        (
          'E06',
          'operacao sensivel com sinais',
          '200 com hardware/App Attest; 403 HARDWARE_ATTESTATION_REQUIRED sem',
          () async => '${await _labPost('sensivel', 'lab_sensivel', signals: true)}',
        ),
        (
          'E07',
          'alto valor (transferir) com sinais',
          '200 ou challenge conforme a politica',
          () async => '${await _labPost('transferir', 'lab_transferir', signals: true)}',
        ),
      ];
      for (final (id, what, expected, action) in events) {
        if (!await _step(id, what, expected, action)) return;
      }
      final opId = 'lab-${_randomHex(12)}';
      final rest = <(String, String, String, Future<String> Function())>[
        (
          'E08a',
          'repetivel, 1a admissao',
          '200 primeiraAdmissao=true',
          () async => '${await _labPost('repetivel', 'lab_repetivel', operationId: opId)}',
        ),
        (
          'E08b',
          'repetivel, mesma operacao (replay legitimo)',
          '200 primeiraAdmissao=false',
          () async => '${await _labPost('repetivel', 'lab_repetivel', operationId: opId)}',
        ),
        ('E09', 'corpo adulterado apos assinar', '401 assinatura invalida', _tamperEvent),
        ('E10', 'mesma requisicao reenviada (replay)', '409 replay', _replayEvent),
        (
          'E11',
          'rajada de 20 assinadas',
          'aceitas; limite do servidor pode recusar',
          () async {
            final (ok, refused) = await _burst('${config.labBase}/basica', 'lab_basica');
            return 'OK $ok aceitas, $refused recusadas';
          },
        ),
        ('E12', 'assinar para host fora da lista', 'HostNotAllowed (o SDK recusa)', _wrongHostEvent),
        (
          'E13',
          'rotacao de chave',
          'OK, nova chave',
          () async {
            await client.rotate(await _fetchChallenge());
            return 'OK';
          },
        ),
        (
          'E14',
          'reset + novo enroll (rotatividade de instalacao) x3',
          '3 instalacoes novas; regra de volume pode agir',
          () async {
            for (var i = 0; i < 3; i++) {
              await client.reset();
              await client.enroll(await _fetchChallenge(), requiresHardware: config.requiresHardware);
            }
            return 'OK 3 enrolls';
          },
        ),
        ('E15', 'reatestacao', 'OK ou Unimplemented (iOS)', _reattestEvent),
      ];
      for (final (id, what, expected, action) in rest) {
        if (!await _step(id, what, expected, action)) return;
      }
      log.line(
        '== FIM. Eventos que dependem do aparelho (root, depurador, emulador, hook): ver a lista do roteiro. ==',
      );
    } finally {
      _exit();
    }
  }

  /// Roda um evento; `false` quando a falha foi de ambiente e o roteiro deve parar.
  Future<bool> _step(String id, String what, String expected, Future<String> Function() action) async {
    await _event(id, what, expected, action);
    if (_environmentFailed) {
      log.line('PARADO no $id: falha de ambiente, nao decisao do servidor');
      return false;
    }
    return true;
  }

  Future<String> _tamperEvent() async {
    // Assina um corpo SEM enviar; envia outro corpo com a assinatura do primeiro.
    final url = '${config.labBase}/basica';
    final signed = await client.sign(
      method: 'POST',
      targetUri: url,
      operation: 'lab_basica',
      bodyBytes: Uint8List.fromList(utf8.encode('{"lab":"x"}')),
    );
    final r = await _plainPost(url, utf8.encode('{"lab":"ADULTERADO"}'), signed.headers);
    return '$r';
  }

  Future<String> _replayEvent() async {
    final first = await _signedPost('${config.labBase}/basica', '{"lab":"r"}', 'lab_basica', capture: true);
    final c = _captured!;
    final second = await _plainPost('${config.labBase}/basica', c.body, c.headers);
    return '1a $first, reenvio $second';
  }

  Future<String> _wrongHostEvent() async {
    try {
      await _signedPost('https://example.com/lab', '{}', config.operation);
      return 'ERRO inesperado assinou e enviou';
    } on DioException catch (e) {
      final inner = e.error;
      if (inner is SentomaruException) return 'ERRO ${inner.code.name}';
      rethrow;
    }
  }

  Future<String> _reattestEvent() async {
    final outcome = await client.reattest();
    return switch (outcome) {
      ReattestationUnsupported() => 'OK Unimplemented (iOS)',
      ReattestationCompleted() => 'OK completed',
      ReattestationNotNow() => 'OK notNow',
      ReattestationRefused() => 'ERRO recusada pelo servidor',
    };
  }

  // ---- Fumaca D22 --------------------------------------------------------------------------------------------------

  /// Subconjunto offline do contrato (`initialize`, `state`, `collectSignals`, `collectSignalsSnapshot`, `sessionId`).
  /// Imprime as linhas do protocolo de D22_SMOKE_APARELHO.md (fumaça D22), com a tag `SentomaruSmoke`: so o nome do
  /// metodo e o resultado, nunca valor.
  Future<void> smoke() async {
    Future<void> step(String method, Future<void> Function() call) async {
      try {
        await call();
        log.smoke('SMOKE flutter $method OK');
      } on SentomaruException catch (e) {
        log.smoke('SMOKE flutter $method FAIL ${e.code.name}');
      } catch (e) {
        log.smoke('SMOKE flutter $method FAIL ${(e is LabRefusal) ? 'LabRefusal' : e.runtimeType}');
      }
    }

    await step('initialize', () async {
      if (config.environment != LabConfig.requiredEnvironment) throw const LabRefusal('ambiente diferente de hml');
      await client.initialize(config.toSdkConfig());
    });
    await step('state', () async => client.state());
    await step('collectSignals', () async => client.collectSignals());
    await step('collectSignalsSnapshot', () async => client.collectSignalsSnapshot());
    await step('sessionId', () async => client.sessionId());
    log.smoke('SMOKE flutter DONE');
    log.line('Fumaca D22 OK concluida (ver a tag SentomaruSmoke no log do aparelho)');
  }

  // ---- HTTP --------------------------------------------------------------------------------------------------------

  /// Pede um desafio novo ao backend de exemplo (POST, cabecalho `X-Demo-User`). A resposta e o OBJETO do desafio
  /// (id, token, attestationChallenge, expiresAt), que vira [EnrollmentChallenge]. Nunca registra o valor.
  Future<EnrollmentChallenge> _fetchChallenge() async {
    final Response<dynamic> res;
    try {
      res = await _plainDio.post<dynamic>(
        config.challengeUrl,
        data: Uint8List.fromList(utf8.encode('{}')),
        options: Options(contentType: 'application/json', headers: {'X-Demo-User': config.demoUser}),
      );
    } on DioException catch (e) {
      throw LabEnvironmentFailure('desafio sem resposta (${e.type.name})');
    }
    if (res.statusCode != 201) throw LabEnvironmentFailure('desafio HTTP ${res.statusCode}');
    log.line('Desafio HTTP 201 (valores nao exibidos)');
    return parseChallenge(res.data);
  }

  /// A resposta do desafio como [EnrollmentChallenge] (objeto, nunca texto).
  @visibleForTesting
  static EnrollmentChallenge parseChallenge(Object? body) {
    final Object? decoded;
    try {
      decoded = body is String ? jsonDecode(body) : body;
    } catch (_) {
      throw const LabEnvironmentFailure('resposta do desafio nao e JSON');
    }
    if (decoded is! Map) {
      throw const LabEnvironmentFailure('resposta do desafio nao e um objeto');
    }
    final map = decoded;
    String? field(List<String> names) {
      for (final n in names) {
        final v = map[n];
        if (v is String && v.isNotEmpty) return v;
      }
      return null;
    }

    final id = field(const ['challengeId', 'id']);
    final token = field(const ['challenge', 'token']);
    final attestation = field(const ['attestationChallenge', 'attestationChallengeB64']);
    final expires = field(const ['expiresAt']);
    if (id == null || token == null || attestation == null || expires == null) {
      throw const LabEnvironmentFailure('resposta do desafio incompleta');
    }
    try {
      return EnrollmentChallenge(
        id: id,
        token: token,
        expiresAt: DateTime.parse(expires),
        attestationChallenge: base64Decode(attestation),
      );
    } on FormatException {
      throw const LabEnvironmentFailure('resposta do desafio com formato invalido');
    }
  }

  /// POST assinado pelo caminho real (Dio + interceptor). [signals] anexa o snapshot RASP em `x-sentomaru-signals`
  /// (o interceptor o assina); [wrongSigner] diverge a assinatura do app esperada; [operationId] vai assinado.
  Future<LabHttpResult> _signedPost(
    String url,
    String jsonBody,
    String operation, {
    bool signals = false,
    bool wrongSigner = false,
    String? operationId,
    bool capture = false,
  }) async {
    final extra = <String, Object?>{'sentomaru_operation': operation, if (capture) 'lab_capture': true};
    if (signals) {
      final snapshot = await client.collectSignalsSnapshot(
        rasp: true,
        appIntegrity: wrongSigner ? _wrongSigner() : _ownSigner(),
      );
      extra['sentomaru_signals'] = snapshot.toJson();
    }
    if (operationId != null) extra['sentomaru_operation_id'] = operationId;
    final res = await _signedDio.post<dynamic>(
      url,
      data: Uint8List.fromList(utf8.encode(jsonBody)),
      options: Options(contentType: 'application/json', headers: {'X-Demo-User': config.demoUser}, extra: extra),
    );
    return LabHttpResult(res.statusCode ?? 0, _codeOf(res.data));
  }

  /// POST de uma rota `/lab/*`, assinado.
  Future<LabHttpResult> _labPost(
    String route,
    String operation, {
    bool signals = false,
    bool wrongSigner = false,
    String? operationId,
  }) => _signedPost(
    '${config.labBase}/$route',
    '{"lab":"$operation"}',
    operation,
    signals: signals,
    wrongSigner: wrongSigner,
    operationId: operationId,
  );

  /// POST sem prova nenhuma (E01, E02).
  Future<LabHttpResult> _unsignedPost(String route, String operation) =>
      _plainPost('${config.labBase}/$route', utf8.encode('{"lab":"$operation"}'), const {});

  /// POST pelo Dio sem interceptor: reenvia cabecalhos ja assinados (adulteracao, replay) ou nenhum.
  Future<LabHttpResult> _plainPost(String url, List<int> body, Map<String, String> headers) async {
    final merged = <String, String>{
      for (final e in headers.entries)
        if (e.key.toLowerCase() != 'content-length') e.key: e.value,
      'X-Demo-User': config.demoUser,
    };
    final res = await _plainDio.post<dynamic>(
      url,
      data: Uint8List.fromList(body),
      options: Options(contentType: 'application/json', headers: merged),
    );
    return LabHttpResult(res.statusCode ?? 0, _codeOf(res.data));
  }

  Future<(int, int)> _burst(String url, String operation) async {
    var ok = 0;
    var refused = 0;
    for (var i = 0; i < 20; i++) {
      final r = await _signedPost(url, '{"lab":"burst$i"}', operation);
      if (r.accepted) {
        ok++;
      } else {
        refused++;
      }
    }
    return (ok, refused);
  }

  static final RegExp _codePattern = RegExp(r'"code"\s*:\s*"([A-Za-z0-9_:.-]{1,60})"');

  String? _codeOf(Object? data) {
    if (data is! String) return null;
    return _codePattern.firstMatch(data)?.group(1);
  }

  String _capturedHeaderNames() {
    final names = _captured?.headers.keys.where((k) {
      final l = k.toLowerCase();
      return l == 'signature' ||
          l == 'signature-input' ||
          l == 'content-digest' ||
          l == 'x-sentomaru-signals' ||
          l == 'authorization';
    });
    return (names ?? const <String>[]).join(',');
  }

  String _randomHex(int length) {
    const digits = '0123456789abcdef';
    return List.generate(length, (_) => digits[_random.nextInt(16)]).join();
  }

  @override
  void dispose() {
    _signedDio.close();
    _plainDio.close();
    super.dispose();
  }
}
