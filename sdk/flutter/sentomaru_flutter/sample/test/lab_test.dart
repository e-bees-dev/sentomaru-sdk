// Laboratorio de eventos (lib/lab): tudo o que nao precisa de aparelho. O SDK e uma plataforma falsa que anota as
// chamadas; a rede e um adaptador falso que anota as requisicoes. Prova: botao -> chamada, recusa de prod, log sem
// valor secreto, eventos E01 a E15, linhas da fumaca D22 e a tela.
import 'dart:convert';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:sentomaru_flutter_sample/examples/detran_go_signed_request.dart';
import 'package:sentomaru_flutter_sample/lab/lab_app.dart';
import 'package:sentomaru_flutter_sample/lab/lab_buttons.dart';
import 'package:sentomaru_flutter_sample/lab/lab_config.dart';
import 'package:sentomaru_flutter_sample/lab/lab_engine.dart';
import 'package:sentomaru_flutter_sample/lab/lab_log.dart';
import 'package:sentomaru_flutter_sample/lab/lab_native.dart';

// Valores que NUNCA podem aparecer no log (o fake os devolve de proposito).
const _secretSession = 'sess-SECRETSESSIONVALUE0123456789';
const _secretSignature = 'sig1=:SECRETSIGNATUREVALUE0123456789abcdef:';
const _secretDigest = 'sha-256=:SECRETDIGESTVALUE0123456789abcdef=:';
const _secretToken = 'SECRETCHALLENGETOKEN0123456789abcdefXYZ';
const _secretChallengeId = '11111111-2222-4333-8444-555555555555';
const _secretKey = 'SECRETKEYIDVALUE0123456789abcdefghijk';
const _secrets = [
  _secretSession,
  'SECRETSESSIONVALUE',
  'SECRETSIGNATUREVALUE',
  'SECRETDIGESTVALUE',
  _secretToken,
  _secretChallengeId,
  'SECRETKEYIDVALUE',
];

const _config = LabConfig(
  organization: 'poc-eval',
  app: 'lab-android',
  environment: 'hml',
  enrollmentUrl: 'https://lab.example/android/integrity/v1/poc-eval/lab-android/hml/installations',
  allowedHost: 'lab.example',
  challengeUrl: 'https://lab.example/android/integrity/challenges',
  labBase: 'https://lab.example/android/lab',
  signedUrl: 'https://lab.example/android/lab/basica',
);

class FakeLabPlatform extends SentomaruFlutterPlatform {
  final calls = <String>[];
  final signRequests = <({String targetUri, String operation, Map<String, String> optional, Uint8List body})>[];
  final snapshotCalls = <({bool rasp, List<String>? signer})>[];
  SentomaruConfig? initializedWith;
  EnrollmentChallenge? lastChallenge;
  InstallationState current = InstallationState.notEnrolled;
  Object? failEnroll;
  var _n = 0;

  @override
  Future<void> initialize(SentomaruConfig config) async {
    calls.add('initialize');
    initializedWith = config;
  }

  @override
  Future<InstallationState> state() async {
    calls.add('state');
    return current;
  }

  @override
  Future<ReenrollmentReason?> reenrollmentReason() async {
    calls.add('reenrollmentReason');
    return null;
  }

  EnrollmentGrant _grant() => const EnrollmentGrant(
    installationId: _secretChallengeId,
    keyId: _secretKey,
    sessionId: _secretSession,
    hardwareStatus: 'hardware',
    attestationStatus: 'verified',
  );

  @override
  Future<EnrollmentGrant> enroll(
    EnrollmentChallenge challenge, {
    bool strongBox = false,
    bool requiresHardware = false,
  }) async {
    calls.add('enroll');
    if (failEnroll != null) throw failEnroll!;
    lastChallenge = challenge;
    current = InstallationState.enrolled;
    return _grant();
  }

  @override
  Future<EnrollmentGrant> rotate(
    EnrollmentChallenge challenge, {
    bool strongBox = false,
    bool requiresHardware = false,
  }) async {
    calls.add('rotate');
    lastChallenge = challenge;
    return _grant();
  }

  @override
  Future<SignedMessageHeaders> sign({
    required String method,
    required String targetUri,
    required String operation,
    required Uint8List bodyBytes,
    Map<String, String> optionalHeaders = const {},
  }) async {
    calls.add('sign');
    signRequests.add((targetUri: targetUri, operation: operation, optional: optionalHeaders, body: bodyBytes));
    _n++;
    return SignedMessageHeaders({
      'Signature': 'sig$_n=:SECRETSIGNATUREVALUE0123456789abcdef:',
      'Signature-Input': 'sig1=("@method" "content-digest");created=1',
      'Content-Digest': _secretDigest,
      'x-sentomaru-session': _secretSession,
      ...optionalHeaders,
    });
  }

  @override
  Future<void> reset() async {
    calls.add('reset');
    current = InstallationState.notEnrolled;
  }

  @override
  Future<List<SignalObservation>> collectSignals() async {
    calls.add('collectSignals');
    return [
      SignalObservation(
        capabilityId: 'os_version',
        version: '1.0.0',
        state: SignalState.detected,
        source: 'client_observed',
        observedAt: DateTime.utc(2026, 11, 18),
      ),
    ];
  }

  @override
  Future<SignalsSnapshot> collectSignalsSnapshot({
    bool rasp = false,
    AppIntegritySignals? appIntegrity,
    bool screen = false,
    bool session = false,
    DeviceThreatSignals? deviceThreat,
    bool nativeHook = false,
    bool virtualized = false,
  }) async {
    calls.add('collectSignalsSnapshot');
    snapshotCalls.add((rasp: rasp, signer: appIntegrity?.expectedSignerDigests));
    return SignalsSnapshot(
      collectedAt: DateTime.utc(2026, 11, 18),
      durationMs: 5,
      observations: [
        ...await collectSignals(),
        // O plugin so manda o `app_signer_mismatch` quando o app da uma lista; com a lista errada ele sai detected.
        if (appIntegrity != null)
          SignalObservation(
            capabilityId: 'app_signer_mismatch',
            version: '1.0.0',
            state: SignalState.detected,
            source: 'client_observed',
            observedAt: DateTime.utc(2026, 11, 18),
          ),
      ],
    );
  }

  @override
  Future<String?> sessionId() async {
    calls.add('sessionId');
    return _secretSession;
  }

  @override
  Future<String> renewSession({String? expectedSessionId}) async {
    calls.add('renewSession');
    return _secretSession;
  }

  @override
  Future<bool> reattestationDue() async {
    calls.add('reattestationDue');
    return false;
  }

  @override
  Future<ReattestationOutcome> reattest({bool strongBox = false}) async {
    calls.add('reattest');
    return const ReattestationUnsupported();
  }
}

class _Sent {
  final String method;
  final Uri uri;
  final Map<String, String> headers;
  final Uint8List body;
  _Sent(this.method, this.uri, this.headers, this.body);
  String get bodyText => utf8.decode(body);
  bool get hasProof => headers.keys.any((k) => k.toLowerCase() == 'signature');
}

/// Servidor falso: desafio 201 (objeto), rotas /lab/* e o que o servidor decidiria nos casos conhecidos.
class FakeServer implements HttpClientAdapter {
  final sent = <_Sent>[];
  int challengeStatus = 201;
  final seenSignatures = <String>{};

  @override
  void close({bool force = false}) {}

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    final bytes = <int>[];
    if (requestStream != null) await requestStream.forEach(bytes.addAll);
    final headers = {for (final e in options.headers.entries) e.key: '${e.value}'};
    final s = _Sent(options.method, options.uri, headers, Uint8List.fromList(bytes));
    sent.add(s);
    ResponseBody reply(int status, String body) => ResponseBody.fromString(
      body,
      status,
      headers: {
        Headers.contentTypeHeader: ['application/json'],
      },
    );

    final path = options.uri.path;
    if (path.endsWith('/integrity/challenges')) {
      if (challengeStatus != 201) return reply(challengeStatus, '{"code":"indisponivel"}');
      return reply(
        201,
        jsonEncode({
          'challengeId': _secretChallengeId,
          'challenge': _secretToken,
          'attestationChallenge': base64Encode(List.filled(32, 7)),
          'expiresAt': '2026-11-18T23:59:00Z',
        }),
      );
    }
    if (!s.hasProof && !path.endsWith('/observar')) return reply(401, '{"code":"proof-required"}');
    if (s.hasProof) {
      final sig = s.headers.entries.firstWhere((e) => e.key.toLowerCase() == 'signature').value;
      final tampered = s.bodyText.contains('ADULTERADO');
      if (tampered) return reply(401, '{"code":"invalid-signature"}');
      if (!seenSignatures.add('$sig|${s.bodyText}')) return reply(401, '{"code":"replay"}');
    }
    return reply(200, '{"ok":true}');
  }
}

class Rig {
  final platform = FakeLabPlatform();
  final server = FakeServer();
  final nativeLines = <(String, String)>[];
  final fileLines = <String>[];
  late final LabLog log = LabLog(
    sink: (tag, line) => nativeLines.add((tag, line)),
    file: (line) async => fileLines.add(line),
  );
  late final SentomaruClient client = SentomaruClient(platform: platform);
  late final LabEngine engine;

  Rig([LabConfig config = _config]) {
    engine = LabEngine(config: config, client: client, log: log, adapter: server);
  }

  List<String> get lines => log.all;
  String get everything => [...lines, ...fileLines, ...nativeLines.map((e) => '${e.$1} ${e.$2}')].join('\n');
}

void main() {
  group('configuracao', () {
    test('recusa qualquer ambiente que nao seja hml, sem criar o SDK', () async {
      final map = <String, Object?>{
        'organization': 'poc-eval',
        'app': 'lab-android',
        'environment': 'prod',
        'enrollmentUrl': 'https://lab.example/x/installations',
        'allowedHost': 'lab.example',
        'challengeUrl': 'https://lab.example/x/c',
        'labBase': 'https://lab.example/x/lab',
      };
      expect(
        () => LabConfig.fromMap(map),
        throwsA(isA<LabRefusal>().having((e) => e.message, 'message', contains('so roda em hml'))),
      );
      expect(() => resolveLabConfig({for (final e in map.entries) e.key: '${e.value}'}), throwsA(isA<LabRefusal>()));
      // Mesmo montada a mao (construtor), a engine recusa antes de chamar o SDK.
      final rig = Rig(
        const LabConfig(
          organization: 'poc-eval',
          app: 'lab-android',
          environment: 'prod',
          enrollmentUrl: 'https://lab.example/x/installations',
          allowedHost: 'lab.example',
          challengeUrl: 'https://lab.example/x/c',
          labBase: 'https://lab.example/x/lab',
          signedUrl: 'https://lab.example/x/lab/basica',
        ),
      );
      await rig.engine.run('Inicializar', rig.engine.initialize);
      expect(rig.platform.calls, isEmpty);
      expect(rig.lines.join('\n'), contains('RECUSADO'));
      await rig.engine.smoke();
      expect(
        rig.nativeLines.where((l) => l.$1 == smokeTag).map((l) => l.$2),
        contains('SMOKE flutter initialize FAIL LabRefusal'),
      );
      expect(rig.platform.initializedWith, isNull);
    });

    test('exige https no host allowedHost e todos os campos', () {
      Map<String, Object?> base() => {
        'organization': 'o',
        'app': 'a',
        'environment': 'hml',
        'enrollmentUrl': 'https://lab.example/i/installations',
        'allowedHost': 'lab.example',
        'challengeUrl': 'https://lab.example/c',
        'labBase': 'https://lab.example/lab',
      };
      expect(LabConfig.fromMap(base()).signedUrl, 'https://lab.example/lab/basica');
      expect(() => LabConfig.fromMap(base()..['challengeUrl'] = 'http://lab.example/c'), throwsA(isA<LabRefusal>()));
      expect(() => LabConfig.fromMap(base()..['labBase'] = 'https://outro.example/lab'), throwsA(isA<LabRefusal>()));
      expect(() => LabConfig.fromMap(base()..remove('app')), throwsA(isA<LabRefusal>()));
    });

    test('lab-config.example.json e valido, so hml e so hosts .example; lab-config.json e ignorado pelo Git', () {
      final example = File('lab-config.example.json').readAsStringSync();
      final config = resolveLabConfig(const {}, fileJson: example);
      expect(config.environment, 'hml');
      expect(config.organization, 'poc-eval');
      for (final url in [config.enrollmentUrl, config.challengeUrl, config.labBase, config.signedUrl]) {
        expect(Uri.parse(url).host, endsWith('.example'));
      }
      expect(config.toSdkConfig().renewalUrl, endsWith('/sessions'));
      expect(File('.gitignore').readAsStringSync(), contains('lab-config.json'));
    });

    test('derivados da enrollmentUrl: renovacao e reatestacao', () {
      final sdk = _config.toSdkConfig();
      const base = 'https://lab.example/android/integrity/v1/poc-eval/lab-android/hml';
      expect(sdk.renewalUrl, '$base/sessions');
      expect(sdk.reattestation!.challengeUrl, '$base/reattestations/challenges');
      expect(sdk.reattestation!.submitUrl, '$base/reattestations');
      expect(sdk.allowedHosts, {'lab.example'});
      sdk.validate();
    });
  });

  group('desafio', () {
    test('e um OBJETO (id, token, expiresAt, attestationChallenge); texto nunca vale', () {
      final c = LabEngine.parseChallenge(
        jsonEncode({
          'challengeId': 'id',
          'challenge': 'token',
          'attestationChallenge': base64Encode([1, 2, 3]),
          'expiresAt': '2026-11-18T23:59:00Z',
        }),
      );
      expect(c.id, 'id');
      expect(c.token, 'token');
      expect(c.attestationChallenge, [1, 2, 3]);
      expect(c.toMap().keys, containsAll(['id', 'token', 'expiresAtEpochMs', 'attestationChallengeB64']));
      expect(() => LabEngine.parseChallenge('"so-uma-string"'), throwsA(isA<LabEnvironmentFailure>()));
      expect(() => LabEngine.parseChallenge('{"challengeId":"x"}'), throwsA(isA<LabEnvironmentFailure>()));
    });
  });

  group('botao -> chamada do SDK', () {
    LabButton button(String id) => labButtons.firstWhere((b) => b.id == id);

    test('cada botao da especificacao existe, uma vez, nos tres grupos', () {
      expect(labButtons.map((b) => b.id).toSet().length, labButtons.length);
      expect(labButtons.map((b) => b.group).toSet(), LabGroup.values.toSet());
      expect(
        labButtons.map((b) => b.id),
        containsAll([
          'initialize',
          'state',
          'enroll',
          'rotate',
          'renew',
          'reattestationDue',
          'reset',
          'runAll',
          'runPolicy',
          'smoke',
          'collectSignals',
          'snapshotRasp',
          'snapshotWrongSigner',
          'signedOk',
          'tamper',
          'replay',
          'burst',
          'wrongHost',
        ]),
      );
      expect(labButtons.where((b) => b.composite).map((b) => b.id), ['runAll', 'runPolicy', 'smoke']);
    });

    test('ciclo de vida: inicializar, estado, enroll, rotacionar, renovar, reatestacao, resetar', () async {
      final rig = Rig();
      Future<List<String>> press(String id) async {
        rig.platform.calls.clear();
        await pressLabButton(rig.engine, button(id));
        return List.of(rig.platform.calls);
      }

      expect(await press('initialize'), ['initialize', 'state']); // o cliente le o estado ao inicializar
      expect(rig.platform.initializedWith!.environment, 'hml');
      expect(await press('state'), ['state', 'reenrollmentReason']);
      expect(await press('enroll'), ['state', 'enroll']); // le o estado antes, para avisar enroll repetido
      // O desafio saiu do POST no challengeUrl com X-Demo-User, e chegou ao SDK como objeto.
      final challengeRequest = rig.server.sent.firstWhere((s) => s.uri.path.endsWith('/integrity/challenges'));
      expect(challengeRequest.method, 'POST');
      expect(challengeRequest.headers['X-Demo-User'], 'lab');
      expect(rig.platform.lastChallenge!.id, _secretChallengeId);
      expect(rig.platform.lastChallenge!.attestationChallenge, hasLength(32));
      expect(await press('rotate'), ['rotate']);
      expect(await press('renew'), ['renewSession']);
      expect(await press('reattestationDue'), ['reattestationDue']);
      expect(await press('reset'), ['reset']);
      expect(
        rig.lines.join('\n'),
        allOf(
          contains('Inicializar OK ambiente flutter/'),
          contains('Enroll OK campos: installationId,keyId,sessionId'),
          contains(' so='),
          contains('Reatestacao devida? OK false'),
          contains('Resetar OK'),
        ),
      );
    });

    test('sinais: coletar, snapshot com RASP, snapshot com assinatura trocada (64 zeros)', () async {
      final rig = Rig();
      rig.platform.calls.clear();
      await pressLabButton(rig.engine, button('collectSignals'));
      expect(rig.platform.calls, ['collectSignals']);
      await pressLabButton(rig.engine, button('snapshotRasp'));
      expect(rig.platform.snapshotCalls.last.rasp, isTrue);
      expect(rig.platform.snapshotCalls.last.signer, isNull);
      await pressLabButton(rig.engine, button('snapshotWrongSigner'));
      expect(rig.platform.snapshotCalls.last.rasp, isTrue);
      expect(rig.platform.snapshotCalls.last.signer, [List.filled(64, '0').join()]);
      // O log nomeia o sinal que compara com a lista (`app_signer_mismatch`), nao o `app_signing_digest` (so presenca).
      final line = rig.lines.lastWhere((l) => l.contains('assinatura do app trocada'));
      expect(line, contains('app_signer_mismatch=detected'));
      expect(line, isNot(contains('app_signing_digest')));
    });

    test('assinadas: valido, adulterado, replay, rajada de 20, outro host', () async {
      final rig = Rig();
      await rig.engine.initialize();
      rig.platform.calls.clear();
      await pressLabButton(rig.engine, button('signedOk'));
      expect(rig.platform.signRequests.single.operation, 'lab_basica');
      expect(rig.platform.signRequests.single.targetUri, _config.signedUrl);
      final valid = rig.server.sent.last;
      expect(valid.bodyText, '{"lab":"ok"}');
      expect(
        valid.headers.entries.firstWhere((e) => e.key.toLowerCase() == 'content-type').value,
        contains('application/json'),
      );
      expect(rig.lines.last, contains('POST assinado valido HTTP 200'));

      await pressLabButton(rig.engine, button('tamper'));
      final tampered = rig.server.sent.last;
      expect(tampered.bodyText, contains('ADULTERADO'));
      expect(tampered.headers['Signature'], valid.headers['Signature']); // a assinatura antiga
      expect(rig.platform.signRequests, hasLength(1)); // nao assinou de novo
      expect(rig.lines.last, contains('HTTP 401 [invalid-signature]'));

      await pressLabButton(rig.engine, button('replay'));
      final replayed = rig.server.sent.last;
      expect(replayed.bodyText, valid.bodyText);
      expect(replayed.headers['Signature'], valid.headers['Signature']);
      expect(rig.lines.last, contains('HTTP 401 [replay]'));

      await pressLabButton(rig.engine, button('burst'));
      expect(rig.platform.signRequests, hasLength(21));
      expect(rig.lines.last, contains('20 aceitas, 0 recusadas'));

      final before = rig.server.sent.length;
      await pressLabButton(rig.engine, button('wrongHost'));
      expect(rig.server.sent.length, before, reason: 'o SDK recusa antes de assinar: nada sai');
      expect(rig.platform.signRequests, hasLength(21));
      expect(rig.lines.last, contains('ERRO hostNotAllowed'));
    });

    test('sem POST valido antes, adulterar e repetir avisam em vez de enviar', () async {
      final rig = Rig();
      await pressLabButton(rig.engine, button('tamper'));
      await pressLabButton(rig.engine, button('replay'));
      expect(rig.server.sent, isEmpty);
      expect(rig.lines, hasLength(2));
    });

    test('erro do SDK vira uma linha ERRO <codigo>', () async {
      final rig = Rig();
      rig.platform.failEnroll = const SentomaruException(SentomaruErrorCode.keyInvalidated, 'chave invalidada');
      await pressLabButton(rig.engine, button('enroll'));
      expect(rig.lines.last, contains('ERRO keyInvalidated'));
    });
  });

  group('eventos das politicas E01 a E15', () {
    test('rodam em ordem, inicializando e inscrevendo sozinhos, com sinais e id de operacao assinados', () async {
      final rig = Rig();
      await rig.engine.runPolicyEvents();
      final text = rig.lines.join('\n');
      for (final id in [
        'E01',
        'E02',
        'E03',
        'E04',
        'E05',
        'E06',
        'E07',
        'E08a',
        'E08b',
        'E09',
        'E10',
        'E11',
        'E12',
        'E13',
        'E14',
        'E15',
      ]) {
        expect(text, contains(' $id '), reason: id);
      }
      final order = [
        for (final l in rig.lines) RegExp(r' (E\d\d[ab]?) ').firstMatch(l)?.group(1),
      ].whereType<String>().toList();
      expect(order, [
        'E01',
        'E02',
        'E03',
        'E04',
        'E05',
        'E06',
        'E07',
        'E08a',
        'E08b',
        'E09',
        'E10',
        'E11',
        'E12',
        'E13',
        'E14',
        'E15',
      ]);
      expect(rig.platform.calls.take(3), [
        'initialize',
        'state',
        'state',
      ], reason: 'inicializou e viu que faltava enroll');
      expect(rig.platform.calls, contains('enroll'));

      String lineOf(String id) => rig.lines.firstWhere((l) => l.contains(' $id '));
      expect(lineOf('E01'), contains('HTTP 401 [proof-required]'));
      expect(lineOf('E02'), contains('HTTP 200'));
      expect(lineOf('E03'), contains('HTTP 200'));
      expect(lineOf('E09'), contains('HTTP 401 [invalid-signature]'));
      expect(lineOf('E10'), contains('reenvio HTTP 401 [replay]'));
      expect(lineOf('E11'), contains('20 aceitas, 0 recusadas'));
      expect(lineOf('E12'), contains('ERRO hostNotAllowed'));
      expect(lineOf('E15'), contains('OK Unimplemented (iOS)'));

      // Sinais (E04..E07) vao em x-sentomaru-signals, assinado; E03 e E08 sem sinais.
      final withSignals = rig.platform.signRequests
          .where((r) => r.optional.containsKey('x-sentomaru-signals'))
          .toList();
      expect(withSignals.map((r) => r.targetUri.split('/').last), ['basica', 'basica', 'sensivel', 'transferir']);
      expect(jsonDecode(withSignals.first.optional['x-sentomaru-signals']!)['catalogVersion'], isNotNull);
      // E05: assinatura esperada trocada (64 zeros); E04 e E06 e E07 sem troca.
      final wrong = rig.platform.snapshotCalls.where((c) => c.signer != null).toList();
      expect(wrong, hasLength(1));
      expect(wrong.single.signer, [List.filled(64, '0').join()]);
      // E08: a mesma operacao duas vezes, o mesmo id assinado.
      final ids = rig.platform.signRequests
          .where((r) => r.optional.containsKey('x-sentomaru-operation-id'))
          .map((r) => r.optional['x-sentomaru-operation-id'])
          .toList();
      expect(ids, hasLength(2));
      expect(ids[0], ids[1]);
      expect(ids[0], startsWith('lab-'));
      // E14: tres resets e tres enrolls novos (alem do primeiro enroll e da rotacao E13).
      expect(rig.platform.calls.where((c) => c == 'reset'), hasLength(3));
      expect(rig.platform.calls.where((c) => c == 'rotate'), hasLength(1));
      expect(text, contains('== FIM.'));
    });

    test('para na primeira falha de ambiente (enroll recusado), sem disparar o E01', () async {
      final rig = Rig();
      rig.platform.failEnroll = const SentomaruException(SentomaruErrorCode.serverRejected, 'recusado');
      await rig.engine.runPolicyEvents();
      expect(rig.lines.join('\n'), contains('ABORTADO falha de ambiente'));
      expect(rig.lines.join('\n'), isNot(contains(' E01 ')));
      expect(rig.server.sent.where((s) => !s.uri.path.endsWith('/integrity/challenges')), isEmpty);
    });

    test('para quando o desafio nao responde 201', () async {
      final rig = Rig();
      rig.server.challengeStatus = 503;
      await rig.engine.runPolicyEvents();
      expect(rig.lines.join('\n'), allOf(contains('ABORTADO'), contains('desafio HTTP 503')));
    });
  });

  group('roteiro completo e disparo sem toque', () {
    test('runAll segue a ordem do contrato e termina com ROTEIRO COMPLETO', () async {
      final rig = Rig();
      await rig.engine.runAll();
      expect(rig.platform.calls.where((c) => ['initialize', 'enroll', 'renewSession', 'rotate'].contains(c)), [
        'initialize',
        'enroll',
        'renewSession',
        'rotate',
      ]);
      expect(rig.lines.last, matches(RegExp(r'ROTEIRO COMPLETO OK N/A=\d+$')));
    });

    test('o resumo so diz OK sem passo em ERRO, lista os passos em ERRO e conta os N/A', () async {
      final bom = Rig();
      await bom.engine.runAll();
      expect(bom.lines.last, matches(RegExp(r'ROTEIRO COMPLETO OK .*N/A=\d+')));
      final ruim = Rig();
      ruim.platform.failEnroll = const SentomaruException(SentomaruErrorCode.serverRejected, 'recusado');
      await ruim.engine.runAll();
      expect(ruim.lines.last, matches(RegExp(r'ROTEIRO COMPLETO ERRO passos em ERRO: .*Enroll.*N/A=\d+')));
      expect(ruim.lines.last, isNot(contains('ROTEIRO COMPLETO OK')));
    });

    test('labauto roda o roteiro; labpolicy roda o roteiro e os eventos', () async {
      final auto = Rig();
      await auto.engine.runLaunch(auto: true, policy: false);
      expect(auto.lines.join('\n'), allOf(contains('ROTEIRO COMPLETO'), isNot(contains(' E01 '))));
      final policy = Rig();
      await policy.engine.runLaunch(auto: false, policy: true);
      expect(policy.lines.join('\n'), allOf(contains('ROTEIRO COMPLETO'), contains(' E15 ')));
      final none = Rig();
      await none.engine.runLaunch(auto: false, policy: false);
      expect(none.lines, isEmpty);
    });
  });

  group('fumaca D22', () {
    test('imprime as linhas do protocolo com a tag SentomaruSmoke, so metodo e resultado', () async {
      final rig = Rig();
      await rig.engine.smoke();
      final smoke = rig.nativeLines.where((l) => l.$1 == smokeTag).map((l) => l.$2).toList();
      expect(smoke, [
        'SMOKE flutter initialize OK',
        'SMOKE flutter state OK',
        'SMOKE flutter collectSignals OK',
        'SMOKE flutter collectSignalsSnapshot OK',
        'SMOKE flutter sessionId OK',
        'SMOKE flutter DONE',
      ]);
      expect(rig.platform.calls, [
        'initialize',
        'state',
        'state',
        'collectSignals',
        'collectSignalsSnapshot',
        'collectSignals',
        'sessionId',
      ]);
      expect(rig.server.sent, isEmpty, reason: 'offline: nenhuma rede');
      for (final line in smoke) {
        expect(line, matches(RegExp(r'^SMOKE flutter (\w+ (OK|FAIL)( \w+)?|DONE)$')));
      }
    });
  });

  group('fumaca D22 lida pelo script de aparelho', () {
    test('a9-d22-hibridos.sh avaliar flutter da PASS nas linhas do lab e FAIL sem a linha DONE', () async {
      final rig = Rig();
      await rig.engine.smoke();
      final lines = rig.nativeLines.where((l) => l.$1 == smokeTag).map((l) => '$smokeTag: ${l.$2}').toList();
      final script = File('${Directory.current.path}/../../../../ops/devices/a9-d22-hibridos.sh');
      expect(script.existsSync(), isTrue, reason: script.path);
      final dir = Directory.systemTemp.createTempSync('d22-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final ok = File('${dir.path}/ok.txt')..writeAsStringSync('${lines.join('\n')}\n');
      final pass = await Process.run('bash', [script.path, 'avaliar', 'flutter', ok.path]);
      expect(pass.exitCode, 0, reason: '${pass.stdout}${pass.stderr}');
      expect(pass.stdout, contains('D22 flutter PASS'));
      final cut = File('${dir.path}/cut.txt')
        ..writeAsStringSync('${lines.where((l) => !l.endsWith('DONE')).join('\n')}\n');
      final fail = await Process.run('bash', [script.path, 'avaliar', 'flutter', cut.path]);
      expect(fail.exitCode, 1);
      expect(fail.stdout, contains('D22 flutter FAIL'));
    });
  });

  group('contratos sem rede (rc.1)', () {
    // Raiz do repositorio: o teste roda em sdk/flutter/sentomaru_flutter/sample.
    final repo = '${Directory.current.path}/../../../..';
    Object? readJson(String rel) => jsonDecode(File('$repo/$rel').readAsStringSync());

    // Validador minimo do que signals-observation-schema-v1.json usa.
    List<String> validate(Map<String, Object?> schema, Object? value, [String path = r'$']) {
      final errors = <String>[];
      switch (schema['type']) {
        case 'object':
          if (value is! Map) return ['$path: nao e objeto'];
          for (final k in (schema['required'] as List? ?? const [])) {
            if (!value.containsKey(k)) errors.add('$path.$k: ausente');
          }
          final props = (schema['properties'] as Map?)?.cast<String, Object?>() ?? const {};
          for (final e in value.entries) {
            if (props.containsKey(e.key)) {
              errors.addAll(validate((props[e.key] as Map).cast<String, Object?>(), e.value, '$path.${e.key}'));
            } else if (schema['additionalProperties'] == false) {
              errors.add('$path.${e.key}: campo fora do contrato');
            } else if (schema['additionalProperties'] is Map) {
              errors.addAll(
                validate((schema['additionalProperties'] as Map).cast<String, Object?>(), e.value, '$path.${e.key}'),
              );
            }
          }
        case 'array':
          if (value is! List) return ['$path: nao e lista'];
          for (var i = 0; i < value.length; i++) {
            errors.addAll(validate((schema['items'] as Map).cast<String, Object?>(), value[i], '$path[$i]'));
          }
        case 'string':
          if (value is! String) return ['$path: nao e texto'];
          final pattern = schema['pattern'] as String?;
          if (pattern != null && !RegExp(pattern).hasMatch(value)) errors.add('$path: fora do padrao');
          final en = schema['enum'] as List?;
          if (en != null && !en.contains(value)) errors.add('$path: fora do conjunto');
          if (schema['format'] == 'date-time' &&
              !RegExp(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$').hasMatch(value)) {
            errors.add('$path: nao e date-time');
          }
        case 'integer':
          if (value is! int) return ['$path: nao e inteiro'];
          final min = schema['minimum'] as num?;
          if (min != null && value < min) errors.add('$path: abaixo do minimo');
      }
      return errors;
    }

    test(
      'o x-sentomaru-signals do lab e todo estado de todo item do catalogo validam contra signals-observation-schema-v1',
      () async {
        final schema = (readJson('contracts/sdk/signals-observation-schema-v1.json') as Map).cast<String, Object?>();
        final catalog = (readJson('contracts/sdk/signals-catalog-v1.json') as Map).cast<String, Object?>();
        final rig = Rig();
        await rig.engine.runAll();
        await rig.engine.runPolicyEvents();
        final headers = [
          for (final s in rig.server.sent)
            for (final e in s.headers.entries)
              if (e.key.toLowerCase() == 'x-sentomaru-signals') e.value,
        ];
        expect(headers, isNotEmpty, reason: 'o roteiro envia sinais assinados');
        for (final h in headers) {
          final decoded = jsonDecode(h) as Map<String, Object?>;
          expect(validate(schema, decoded), isEmpty);
          expect(decoded['catalogVersion'], catalog['version']);
        }
        var count = 0;
        for (final c in (catalog['capabilities'] as List).cast<Map<String, Object?>>()) {
          for (final st in (c['supportedStates'] as List).cast<String>()) {
            final state = SignalState.values.firstWhere(
              (v) => v.wireName == st,
              orElse: () => throw StateError('estado $st'),
            );
            final snapshot = SignalsSnapshot(
              collectedAt: DateTime.utc(2026, 11, 18),
              durationMs: 1,
              observations: [
                SignalObservation(
                  capabilityId: c['capabilityId']! as String,
                  version: c['version']! as String,
                  state: state,
                  source: c['source']! as String,
                  observedAt: DateTime.utc(2026, 11, 18),
                  data: const {'k': 'v'},
                ),
              ],
            );
            final wire = jsonDecode(snapshot.toJson()) as Map<String, Object?>;
            expect(validate(schema, wire), isEmpty, reason: '${c['capabilityId']}/$st');
            // Os ids server_verified so o servidor produz: o Flutter os tira do cabecalho (signals_snapshot.dart).
            expect(
              (wire['observations'] as List).length,
              c['source'] == 'server_verified' ? 0 : 1,
              reason: '${c['capabilityId']}',
            );
            count++;
          }
        }
        expect(count, greaterThanOrEqualTo((catalog['capabilities'] as List).length));
      },
    );

    test('nada que o servidor deriva e o export descarta sai do lab (attested_version_code incluido)', () async {
      final training = (readJson('contracts/ml/training-event-schema-v2.json') as Map).cast<String, Object?>();
      final uses = <String, List<(String, String)>>{};
      for (final t in (training['tables'] as List).cast<Map<String, Object?>>()) {
        for (final c in (t['columns'] as List).cast<Map<String, Object?>>()) {
          uses.putIfAbsent(c['name']! as String, () => []).add((c['origin']! as String, c['export']! as String));
        }
      }
      final forbidden = [
        for (final e in uses.entries)
          if (e.key != 'id' && e.value.every((u) => u.$2 == 'drop' && u.$1.startsWith('server (API'))) e.key,
      ];
      expect(forbidden, contains('attested_version_code'));
      String camel(String s) => s.replaceAllMapped(RegExp(r'_([a-z])'), (m) => m[1]!.toUpperCase());
      final names = {
        for (final n in forbidden) ...[n, camel(n), n.replaceAll('_', '-')],
      };
      List<String> keysOf(Object? v, [List<String>? out]) {
        out ??= [];
        if (v is List) {
          for (final x in v) {
            keysOf(x, out);
          }
        } else if (v is Map) {
          for (final e in v.entries) {
            out.add(e.key as String);
            keysOf(e.value, out);
          }
        }
        return out;
      }

      final rig = Rig();
      await rig.engine.runAll();
      await rig.engine.runPolicyEvents();
      await rig.engine.smoke();
      for (final s in rig.server.sent) {
        final keys = [...s.headers.keys];
        if (s.bodyText.startsWith('{')) keys.addAll(keysOf(jsonDecode(s.bodyText)));
        for (final e in s.headers.entries) {
          if (e.key.toLowerCase() == 'x-sentomaru-signals') keys.addAll(keysOf(jsonDecode(e.value)));
        }
        for (final k in keys) {
          expect(names.contains(k), isFalse, reason: 'o lab enviou $k');
        }
      }
      for (final n in names) {
        expect(rig.everything.contains(n), isFalse, reason: 'o log mostra $n');
      }
    });

    test(
      'versoes: plugin, modulos Android/iOS e sample em 1.0.0-rc.6; o sample usa o plugin local, nada publicado',
      () {
        String read(String rel) => File('$repo/$rel').readAsStringSync();
        const v = '1.0.0-rc.6';
        expect(
          RegExp(
            r'^version: (\S+)',
            multiLine: true,
          ).firstMatch(read('sdk/flutter/sentomaru_flutter/pubspec.yaml'))![1],
          v,
        );
        expect(
          read('sdk/flutter/sentomaru_flutter/android/build.gradle.kts'),
          contains('val sentomaruSdkVersion = "$v"'),
        );
        expect(read('sdk/flutter/sentomaru_flutter/ios/sentomaru_flutter.podspec'), contains(v));
        final sample = read('sdk/flutter/sentomaru_flutter/sample/pubspec.yaml');
        expect(sample, matches(RegExp(r'sentomaru_flutter:\s*\n\s*path: \.\./')));
        expect(sample, contains('publish_to: none'));
        expect(read('sdk/flutter/sentomaru_flutter/pubspec.yaml'), contains('publish_to: none'));
      },
    );
  });

  group('exemplo copiavel (examples/detran_go_signed_request.dart)', () {
    test('post assina o corpo em bytes com a operacao e envia os cabecalhos da assinatura', () async {
      final rig = Rig();
      await rig.engine.initialize();
      await rig.engine.enroll();
      final dio = Dio(BaseOptions(validateStatus: (_) => true))..httpClientAdapter = rig.server;
      final api = SignedApi(client: rig.client, dio: dio, baseUrl: 'https://lab.example/x/lab');
      final before = rig.server.sent.length;
      final response = await api.post('/basica', {'cpf': 'nunca-no-log', 'valor': 10}, operation: 'consultar');
      expect(response.statusCode, 200);
      final sent = rig.server.sent[before];
      expect(sent.uri.path, '/x/lab/basica');
      expect(sent.hasProof, isTrue);
      expect(sent.bodyText, '{"cpf":"nunca-no-log","valor":10}');
      expect(rig.platform.calls, contains('sign'));
    });

    test('textForUser so devolve texto quando a operacao ficou bloqueada', () {
      expect(textForUser(const SentomaruException(SentomaruErrorCode.keyInvalidated, 'x'), locale: 'pt-BR'), isNotNull);
      expect(textForUser(const SentomaruException(SentomaruErrorCode.cancelled, 'x')), isNull);
      expect(textForUser(StateError('x')), isNull);
    });
  });

  group('erro do SDK no log', () {
    String describe(String code, [String message = 'm']) => LabEngine.describeError(
      SentomaruException.fromPlatformException(PlatformException(code: code, message: message)),
    );

    test('o codigo que o enum nao nomeia mostra o token nativo e se e bloqueio ao usuario', () {
      expect(describe('SignatureFormat'), 'ERRO unknown [SignatureFormat] m');
      expect(describe('InvalidArgument'), 'ERRO unknown [InvalidArgument] m');
      expect(describe('AssetNotFound'), 'ERRO unknown [AssetNotFound] m');
    });

    test('o codigo nomeado segue como antes, com a marca de bloqueio quando o vetor manda', () {
      expect(describe('KeyInvalidated'), 'ERRO keyInvalidated (bloqueio ao usuario) m');
      expect(describe('KeyUnavailable'), 'ERRO keyUnavailable (bloqueio ao usuario) m');
      expect(describe('StorageUnavailable'), 'ERRO storageUnavailable (bloqueio ao usuario) m');
      expect(describe('NetworkUnavailable'), 'ERRO networkUnavailable (bloqueio ao usuario) m');
      expect(describe('Cancelled'), 'ERRO cancelled m');
      expect(
        describe('ServerRejected:INVALID', 'x server-code=hardware-not-proven'),
        'ERRO serverRejected hardware-not-proven (bloqueio ao usuario) x server-code=hardware-not-proven',
      );
      // L18: com o motivo do 422 (bridge novo) o lab o imprime; sem o token (servidor antigo) a linha e a de antes.
      expect(
        describe('ServerRejected:INVALID', 'x attestation-reason=app_id_mismatch server-code=hardware-not-proven'),
        'ERRO serverRejected hardware-not-proven attestation-reason=app_id_mismatch (bloqueio ao usuario) x attestation-reason=app_id_mismatch server-code=hardware-not-proven',
      );
    });

    test('texto livre no codigo nunca vira token no log', () {
      expect(describe('free text secret=abc123'), 'ERRO unknown m');
    });
  });

  group('o log nunca leva valor secreto', () {
    test('roteiro, eventos e erros: nada de sessionId, chave, assinatura, resumo, token nem id de desafio', () async {
      final rig = Rig();
      await rig.engine.runAll();
      await rig.engine.runPolicyEvents();
      await rig.engine.smoke();
      // Excecao cujo texto traz valores secretos: o log nunca os repete.
      rig.platform.failEnroll = const SentomaruException(
        SentomaruErrorCode.unknown,
        'falha $_secretSession $_secretSignature $_secretDigest token=$_secretToken id=$_secretChallengeId key=$_secretKey',
      );
      await rig.engine.run('Enroll', rig.engine.enroll);
      final all = rig.everything;
      for (final secret in _secrets) {
        expect(all, isNot(contains(secret)), reason: 'vazou: $secret');
      }
      expect(all, contains('[omitido]'));
      await Future<void>.delayed(Duration.zero);
      expect(rig.fileLines, isNotEmpty);
      expect(rig.fileLines.length, rig.lines.length + rig.nativeLines.where((l) => l.$1 == smokeTag).length);
      expect(rig.nativeLines.every((l) => l.$1 == labTag || l.$1 == smokeTag), isTrue);
    });

    test('scrubSecrets troca a forma do segredo e deixa nomes e codigos', () {
      expect(scrubSecrets('Signature: sig1=:AAAAAAAAAAAAAAAA:'), isNot(contains('AAAA')));
      expect(scrubSecrets('sid $_secretChallengeId'), contains('[omitido]'));
      expect(scrubSecrets('jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcDEF123'), contains('[omitido]'));
      expect(scrubSecrets('sessao sess-abcdef123456'), contains('[omitido]'));
      expect(scrubSecrets('token QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo='), contains('[omitido]'));
      const ok =
          'E05 assinatura do app trocada HTTP 403 [APP_SIGNING_DIGEST_MISMATCH] collectSignalsSnapshot reattestationChallengeUrl app_signing_digest';
      expect(scrubSecrets(ok), ok);
    });

    test('a tela mostra so as ultimas 40 linhas; o arquivo guarda todas', () async {
      final file = <String>[];
      final log = LabLog(file: (l) async => file.add(l));
      for (var i = 0; i < 55; i++) {
        log.line('linha $i OK');
      }
      expect(log.visible, hasLength(40));
      expect(log.visible.first, endsWith('linha 15 OK'));
      expect(log.all, hasLength(55));
      await Future<void>.delayed(Duration.zero);
      await Future<void>.delayed(Duration.zero);
      expect(file, hasLength(55));
    });

    test('o arquivo recebe cada linha inteira e na ordem: uma escrita so comeca quando a anterior termina', () async {
      // Escritas em append sem esperar umas pelas outras se entrelacam: a linha chega cortada ou some (E14/E15 do iPhone).
      var running = 0;
      var overlapped = false;
      final written = <String>[];
      final log = LabLog(
        file: (l) async {
          running++;
          if (running > 1) overlapped = true;
          await Future<void>.delayed(const Duration(milliseconds: 2));
          written.add(l);
          running--;
        },
      );
      for (var i = 0; i < 30; i++) {
        log.line('E${i + 1} OK');
      }
      for (var i = 0; i < 500 && written.length < 30; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(overlapped, isFalse);
      expect(written, hasLength(30));
      for (var i = 0; i < 30; i++) {
        expect(written[i], endsWith('E${i + 1} OK'));
      }
    });

    test('uma escrita que falha nao para as seguintes', () async {
      final written = <String>[];
      var n = 0;
      final log = LabLog(
        file: (l) async {
          if (n++ == 1) throw StateError('disco');
          written.add(l);
        },
      );
      for (var i = 0; i < 4; i++) {
        log.line('L$i OK');
      }
      for (var i = 0; i < 500 && written.length < 3; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(written, hasLength(3));
    });
  });

  group('tela', () {
    testWidgets('abertura com logo e legenda, depois a tela de botoes (sem toque)', (tester) async {
      final rig = Rig();
      await tester.pumpWidget(LabApp(engine: rig.engine, log: rig.log));
      expect(find.byKey(const Key('lab_logo')), findsOneWidget);
      expect(find.text('Laboratório de eventos · HML'), findsOneWidget);
      expect(find.byKey(const Key('lab_btn_initialize')), findsNothing);
      await tester.pump(const Duration(milliseconds: 3200));
      await tester.pump(const Duration(milliseconds: 100));
      expect(find.byKey(const Key('lab_btn_initialize')), findsOneWidget);
    });

    testWidgets('botoes com altura minima de 52, tres grupos, toque chama o SDK', (tester) async {
      final rig = Rig();
      await tester.binding.setSurfaceSize(const Size(420, 2400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(LabApp(engine: rig.engine, log: rig.log, skipSplash: true));
      for (final g in LabGroup.values) {
        expect(find.text(g.title), findsOneWidget);
      }
      for (final b in labButtons) {
        final size = tester.getSize(find.byKey(Key('lab_btn_${b.id}')));
        expect(size.height, greaterThanOrEqualTo(52), reason: b.id);
      }
      await tester.tap(find.byKey(const Key('lab_btn_initialize')));
      await tester.pumpAndSettle();
      expect(rig.platform.calls, contains('initialize'));
      expect(find.textContaining('Inicializar OK'), findsOneWidget);
    });

    testWidgets('configuracao recusada aparece na tela e no log', (tester) async {
      final rig = Rig();
      await tester.pumpWidget(
        LabApp(engine: null, log: rig.log, refusal: 'RECUSADO: o laboratorio so roda em hml', skipSplash: true),
      );
      expect(find.byKey(const Key('lab_refusal')), findsOneWidget);
      expect(find.textContaining('so roda em hml'), findsOneWidget);
      expect(rig.lines.join(), contains('RECUSADO'));
    });

    testWidgets('labauto roda o roteiro assim que a tela de botoes abre', (tester) async {
      final rig = Rig();
      await tester.runAsync(() async {
        await tester.pumpWidget(
          LabApp(engine: rig.engine, log: rig.log, launch: const LabLaunch(auto: true), skipSplash: true),
        );
        for (var i = 0; i < 100 && !rig.lines.any((l) => l.contains('ROTEIRO COMPLETO')); i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      });
      expect(rig.lines.join('\n'), contains('ROTEIRO COMPLETO'));
    });
  });
}
