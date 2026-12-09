import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:shared_preferences/shared_preferences.dart';

String _wire(SentomaruRetry retry) =>
    retry.name.replaceAllMapped(RegExp('[A-Z]'), (m) => '_${m[0]!.toLowerCase()}');

/// Answers each request with the next scripted (status, body).
class _Adapter implements HttpClientAdapter {
  _Adapter(this.script);
  final List<(int, Map<String, Object?>)> script;
  final List<RequestOptions> sent = [];

  @override
  Future<ResponseBody> fetch(RequestOptions options, Stream<Uint8List>? requestStream, Future<void>? cancelFuture) async {
    sent.add(options);
    final (status, body) = script[sent.length - 1 < script.length ? sent.length - 1 : script.length - 1];
    return ResponseBody.fromString(jsonEncode(body), status, headers: {
      'content-type': ['application/json'],
    });
  }

  @override
  void close({bool force = false}) {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('contract vectors (contracts/sdk/gate-refusals-v1-vectors.json)', () {
    final file = File('../../../contracts/sdk/gate-refusals-v1-vectors.json');
    final cases = (jsonDecode(file.readAsStringSync()) as Map)['cases'] as List;
    expect(cases.length, greaterThan(25));
    for (final c in cases.cast<Map<String, dynamic>>()) {
      final got = SentomaruRefusal.fromResponse(c['status'] as int, c['body'], route: c['route'] as String?, presenceExpected: c['presence'] == true);
      final want = c['expect'] as Map<String, dynamic>?;
      expect(
        got == null ? null : {'type': got.type.name, 'retry': _wire(got.retry), if (got.challengeKind != null) 'challengeKind': got.challengeKind},
        want,
        reason: c['name'] as String,
      );
    }
  });

  test('details of a refusal: until, wait, fail closed; a reason code never leaks', () {
    final suspended = SentomaruRefusal.fromResponse(403, '{"code":"installation-suspended","suspendedUntil":"2026-12-08T15:00:00Z"}')!;
    expect(suspended.suspendedUntil, DateTime.utc(2026, 12, 8, 15));
    expect(SentomaruRefusal.fromResponse(429, null, retryAfterHeader: '30')!.retryAfter, const Duration(seconds: 30));
    expect(SentomaruRefusal.fromResponse(503, {'code': 'integrity-unavailable'})!.failClosed, isTrue);
    final denied = SentomaruRefusal.fromResponse(403, {'code': 'ROOT_DETECTED'}, route: '/a?token=x')!;
    final diagnosis = RefusalDiagnosis.of(denied);
    expect(diagnosis.copyText, isNot(contains('ROOT')));
    expect(diagnosis.copyText, isNot(contains('token')));
    expect(diagnosis.supportCode, 'SM-H403');
    expect(diagnosis.category, 'policy-denied');
  });

  test('strings: pt-BR and en, overridable', () {
    final refusal = SentomaruRefusal.fromResponse(503, {'code': 'integrity-unavailable'})!;
    expect(const SentomaruStrings().message(refusal), contains('Nada foi enviado'));
    expect(const SentomaruStrings(locale: 'en').message(refusal), contains('Nothing was sent'));
    expect(const SentomaruStrings(overrides: {SentomaruRefusalType.integrityUnavailable: 'x'}).message(refusal), 'x');
  });

  Dio dioWith(_Adapter adapter, SentomaruRecovery recovery, List<SentomaruRefusal> seen, List<SentomaruRefusalInterceptor> out) {
    final dio = Dio()..httpClientAdapter = adapter;
    final interceptor = SentomaruRefusalInterceptor(dio: dio, recovery: recovery, onRefusal: (r, _) => seen.add(r));
    dio.interceptors.add(interceptor);
    out.add(interceptor);
    return dio;
  }

  test('reattest and fresh signals repeat once, then give the refusal back', () async {
    for (final kind in ['reattest', 'fresh_signals']) {
      final refused = (401, <String, Object?>{'code': 'challenge-required', 'challengeKind': kind});
      var recoveries = 0;
      final recovery = SentomaruRecovery(
        reattest: () async => ++recoveries > 0,
        freshSignals: () async => 'signals-${++recoveries}',
      );
      final seen = <SentomaruRefusal>[];
      final ok = _Adapter([refused, (200, {})]);
      final response = await dioWith(ok, recovery, seen, []).post<dynamic>('https://x.test/a', options: Options(headers: {'x-sentomaru-signals': 'old', 'Signature': 's'}));
      expect(response.statusCode, 200);
      expect(ok.sent.length, 2);
      expect(ok.sent[1].headers.keys.map((k) => k.toLowerCase()), isNot(contains('signature')));
      expect(seen, isEmpty);

      final never = _Adapter([refused]);
      await expectLater(dioWith(never, recovery, seen, []).post<dynamic>('https://x.test/a'), throwsA(isA<DioException>()));
      expect(never.sent.length, 2, reason: '$kind repeats exactly once');
      expect(seen.length, 1);
    }
  });

  test('tx replay signs again once; nothing else repeats', () async {
    final seen = <SentomaruRefusal>[];
    final recovery = SentomaruRecovery(resign: (_) async => 'new-signature');
    final replay = _Adapter([(409, {'code': 'tx-nonce-replay'}), (200, {})]);
    await dioWith(replay, recovery, seen, []).post<dynamic>('https://x.test/a');
    expect(replay.sent[1].extra['sentomaru_tx_signature'], 'new-signature');

    for (final body in [{'code': 'policy-denied'}, {'code': 'operation-replayed'}, {'code': 'something-new'}]) {
      final adapter = _Adapter([(403, body)]);
      await expectLater(dioWith(adapter, recovery, seen, []).post<dynamic>('https://x.test/a'), throwsA(isA<DioException>()));
      expect(adapter.sent.length, 1);
    }
  });

  test('rebind runs the ladder and never repeats the operation; the state is exposed', () async {
    var rebinds = 0;
    final out = <SentomaruRefusalInterceptor>[];
    final adapter = _Adapter([(403, {'code': 'session-binding-required'})]);
    final dio = dioWith(adapter, SentomaruRecovery(rebind: () async => rebinds++), [], out);
    final states = <SentomaruGateState>[];
    out.single.states.listen(states.add);
    await expectLater(dio.post<dynamic>('https://x.test/a'), throwsA(isA<DioException>()));
    await Future<void>.delayed(Duration.zero);
    expect([rebinds, adapter.sent.length], [1, 1]);
    expect(states, [SentomaruGateState.binding, SentomaruGateState.ready]);
  });

  test('the banner stays while the rebind runs and leaves when it ends, ok or not', () async {
    for (final (code, fails, last) in [
      ('session-unavailable', false, SentomaruGateState.ready),
      ('session-unavailable', true, SentomaruGateState.ready),
      ('installation-revoked', false, SentomaruGateState.ready),
      ('installation-revoked', true, SentomaruGateState.revoked),
    ]) {
      final ladder = Completer<void>();
      final out = <SentomaruRefusalInterceptor>[];
      final dio = dioWith(_Adapter([(403, {'code': code})]), SentomaruRecovery(rebind: () => ladder.future), [], out);
      await expectLater(dio.post<dynamic>('https://x.test/a'), throwsA(isA<DioException>()));
      expect(out.single.state, SentomaruGateState.binding, reason: code);
      fails ? ladder.completeError(StateError('x')) : ladder.complete();
      await Future<void>.delayed(Duration.zero);
      expect(out.single.state, last, reason: '$code fails=$fails');
    }
  });

  test('a missing presence signature asks the person once and repeats with it', () async {
    const challenge = (401, {'code': 'challenge-required'});
    Options presence() => Options(extra: {SentomaruRefusalInterceptor.requiresPresenceKey: true});
    var asked = 0;
    final seen = <SentomaruRefusal>[];

    final adapter = _Adapter([challenge, (200, <String, Object?>{})]);
    await dioWith(adapter, SentomaruRecovery(resign: (_) async => 'sig-${++asked}'), seen, [])
        .post<dynamic>('https://x.test/a', options: presence());
    expect([asked, adapter.sent.length, seen.length], [1, 2, 0]);

    // Cancelled by the person: nothing is repeated and the refusal says what was missing.
    final cancelled = _Adapter([challenge]);
    await expectLater(dioWith(cancelled, SentomaruRecovery(resign: (_) async => null), seen, []).post<dynamic>('https://x.test/a', options: presence()),
        throwsA(isA<DioException>()));
    expect([cancelled.sent.length, seen.single.type], [1, SentomaruRefusalType.presenceRequired]);

    // An operation that did not declare presence keeps the generic challenge and asks nothing.
    final plain = _Adapter([challenge]);
    await expectLater(dioWith(plain, SentomaruRecovery(resign: (_) async => 'sig-${++asked}'), seen, []).post<dynamic>('https://x.test/a'),
        throwsA(isA<DioException>()));
    expect([asked, plain.sent.length, seen.last.type], [1, 1, SentomaruRefusalType.challenge]);
  });

  test('an account switch during the recovery stops the resend', () async {
    var session = 'a';
    final adapter = _Adapter([(401, {'code': 'challenge-required', 'challengeKind': 'reattest'}), (200, {})]);
    final dio = dioWith(adapter, SentomaruRecovery(sessionId: () async => session, reattest: () async {
      session = 'b';
      return true;
    }), [], []);
    await expectLater(dio.post<dynamic>('https://x.test/a'), throwsA(isA<DioException>()));
    expect(adapter.sent.length, 1);
  });

  test('three outages in the window turn the banner on; one good answer turns it off', () async {
    final out = <SentomaruRefusalInterceptor>[];
    final down = (503, <String, Object?>{'code': 'integrity-unavailable'});
    final dio = dioWith(_Adapter([down, down, down, (200, {})]), const SentomaruRecovery(), [], out);
    for (var i = 0; i < 3; i++) {
      await expectLater(dio.get<dynamic>('https://x.test/a'), throwsA(isA<DioException>()));
    }
    expect(out.single.state, SentomaruGateState.unavailable);
    await dio.get<dynamic>('https://x.test/a');
    expect(out.single.state, SentomaruGateState.ready);
  });

  test('outbox keeps one record (the first), sends it later, drops an old one', () async {
    SharedPreferences.setMockInitialValues({});
    var accept = false;
    final sent = <Object?>[];
    var now = DateTime.utc(2026, 12, 8, 12);
    final outbox = SentomaruRefusalOutbox(
        now: () => now,
        send: (r) async {
          if (accept) sent.add(r['supportCode']);
          return accept;
        });
    Map<String, Object?> report(String code) => {'supportCode': code, 'occurredAt': now.toIso8601String()};
    await outbox.reportOrKeep(report('SM-H403'));
    await outbox.reportOrKeep(report('SM-H503'));
    expect((await outbox.pending())!['offline'], isTrue);
    accept = true;
    await outbox.flush();
    expect(sent, ['SM-H403']);
    expect(await outbox.pending(), isNull);

    accept = false;
    await outbox.reportOrKeep(report('SM-H403'));
    now = now.add(const Duration(hours: 25));
    expect(await outbox.pending(), isNull);
    outbox.dispose();
  });
}
