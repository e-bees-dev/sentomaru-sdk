import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

/// D-10b: what the Dart side does on iOS. The native iOS side (ios/Classes) answers the lifecycle methods like Android
/// and, since the D-10e, the signals (`collectSignals`, `collectSignalsSnapshot`); signal events are decided here, before
/// the channel, and reattestation is native on iOS since w220-18.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final platform = MethodChannelSentomaruFlutter();
  const channel = MethodChannel('sentomaru_flutter');
  final calls = <MethodCall>[];

  setUp(() {
    calls.clear();
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      switch (call.method) {
        case 'collectSignals':
          return [_native('root_indicated', 'not_detected', {'jb_path': 'false'})];
        case 'collectSignalsSnapshot':
          final rasp = call.arguments['rasp'] == true;
          final integrity = (call.arguments as Map).containsKey('expectedSignerDigests');
          return {
            'collectedAt': '2026-10-29T12:00:00.000Z',
            'durationMs': 0,
            'observations': [
              _native('root_indicated', 'not_detected', {'jb_path': 'false'}),
              if (rasp) _native('root_artifacts', 'unsupported', {}),
              if (integrity) _native('code_integrity', 'unsupported', {}),
            ],
          };
        case 'enroll':
          return {
            'installationId': 'i',
            'keyId': 'k',
            'sessionId': 's',
            'hardwareStatus': 'device_attested',
            'attestationStatus': 'verified',
          };
      }
      return null;
    });
  });

  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);
  });

  test('D-10e: collectSignals asks the native side, which answers the iOS observations', () async {
    final signals = await platform.collectSignals();
    expect(signals.single.capabilityId, 'root_indicated');
    expect(signals.single.state, SignalState.notDetected);
    expect(signals.single.data, {'jb_path': 'false'});
    expect(calls.map((c) => c.method), ['collectSignals']);
  });

  test('D-10e: collectSignalsSnapshot goes to the native side with the Android arguments', () async {
    final snapshot = await platform.collectSignalsSnapshot();
    expect(snapshot.observations.map((o) => o.capabilityId), ['root_indicated']);
    expect(snapshot.collectedAt, DateTime.utc(2026, 10, 29, 12));
    final both = await platform.collectSignalsSnapshot(
      rasp: true,
      appIntegrity: AppIntegritySignals(expectedSignerDigests: ['ab' * 32]),
    );
    expect(both.observations.map((o) => o.capabilityId), ['root_indicated', 'root_artifacts', 'code_integrity']);
    expect(calls.map((c) => c.method), ['collectSignalsSnapshot', 'collectSignalsSnapshot']);
    expect(calls.first.arguments, {'rasp': false});
    expect(calls.last.arguments, {'rasp': true, 'expectedSignerDigests': ['ab' * 32]});
    expect(SignalsSnapshot(collectedAt: both.collectedAt, durationMs: 0, observations: both.observations).toMap()
        ['observations'], hasLength(3));
  });

  test('#816: iOS bundle reference goes to the channel as expectedBundleId/expectedTeamId', () async {
    await platform.collectSignalsSnapshot(
      rasp: true,
      appIntegrity: AppIntegritySignals(
          expectedSignerDigests: const [], expectedIosBundleId: 'br.com.ebees.app', expectedIosTeamId: 'ABCDE12345'),
    );
    expect(calls.last.arguments, {
      'rasp': true,
      'expectedSignerDigests': <String>[],
      'expectedBundleId': 'br.com.ebees.app',
      'expectedTeamId': 'ABCDE12345',
    });
  });

  test('#816: a malformed iOS bundle id or team id never reaches the channel', () async {
    for (final bad in [
      AppIntegritySignals(expectedSignerDigests: const [], expectedIosBundleId: ''),
      AppIntegritySignals(expectedSignerDigests: const [], expectedIosBundleId: 'a b'),
      AppIntegritySignals(expectedSignerDigests: const [], expectedIosTeamId: 'abcde12345'),
      AppIntegritySignals(expectedSignerDigests: const [], expectedIosTeamId: 'ABC'),
    ]) {
      expect(() => platform.collectSignalsSnapshot(appIntegrity: bad), throwsA(isA<SentomaruException>()));
    }
    expect(calls, isEmpty);
  });

  test('D-10e: a refused digest never reaches the channel', () async {
    expect(
      () => platform.collectSignalsSnapshot(appIntegrity: AppIntegritySignals(expectedSignerDigests: ['abc'])),
      throwsA(isA<SentomaruException>()),
    );
    expect(calls, isEmpty);
  });

  test('w220-18: reattestation reaches the native iOS side with the same names; strongBox goes along and is ignored there', () async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      switch (call.method) {
        case 'reattestationDue':
          return true;
        case 'reattest':
        case 'reattestIfDue':
          return {'outcome': 'notNow', 'reason': 'RATE_LIMITED', 'retryAfterMs': 90000};
      }
      return null;
    });
    expect(await platform.reattestationDue(), isTrue);
    final wait = await platform.reattestIfDue() as ReattestationNotNow;
    expect(wait.reason, ReattestationWait.rateLimited);
    expect(wait.retryAfter, const Duration(seconds: 90));
    expect(await platform.reattest(strongBox: true), isA<ReattestationNotNow>());
    expect(calls.map((c) => c.method), ['reattestationDue', 'reattestIfDue', 'reattest']);
    expect(calls.map((c) => c.arguments), [null, {'strongBox': false}, {'strongBox': true}]);
  });

  test('w220-18: a completed iOS reattestation is read as Android\'s, null evaluations included', () async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      return {
        'outcome': 'completed',
        'result': {
          'installationId': 'i',
          'challengeId': 'c',
          'reattestedAt': '2026-12-21T12:00:00Z',
          'hardwareStatus': 'device_attested',
          'attestationStatus': 'verified',
          'attestationReason': 'app_assertion',
          'buildMatchState': 'unsupported',
          'buildMatchReason': null,
          'appIdentityState': 'unknown',
          'appIdentityReason': 'registry_empty',
          'replayed': false,
        },
      };
    });
    final done = await platform.reattest() as ReattestationCompleted;
    expect(done.result.hardwareStatus, 'device_attested');
    expect(done.result.attestationReason, 'app_assertion');
    expect(done.result.buildMatchReason, isNull);
    final refused = await (() async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
          channel, (call) async => {'outcome': 'refused', 'code': 'reattestation-disabled', 'status': 403});
      return platform.reattestIfDue();
    })() as ReattestationRefused;
    expect(refused.code, 'reattestation-disabled');
    expect(refused.status, 403);
  });

  test('signal events use the EventChannel, not the method channel', () async {
    expect(platform.signalEventsSupported, isTrue); // D-15c: the three baseline ids, over the EventChannel
    expect(calls, isEmpty);
  });

  test('enroll goes to the native side with the same arguments as on Android (it ignores strongBox)', () async {
    final grant = await platform.enroll(
      EnrollmentChallenge(id: 'c', token: 't', expiresAt: DateTime.utc(2030), attestationChallenge: Uint8List(32)),
      strongBox: true,
    );
    expect(grant.hardwareStatus, 'device_attested');
    expect(grant.isHardware, isFalse, reason: 'App Attest is never hardware (D-IOS7)');
    expect(calls.single.arguments['strongBox'], isTrue);
    expect(calls.single.arguments['requiresHardware'], isFalse);
  });
}

Map<String, Object?> _native(String id, String state, Map<String, String> data) => {
      'capabilityId': id,
      'version': '1.0.0',
      'state': state,
      'source': 'client_observed',
      'observedAt': '2026-10-29T12:00:00.000Z',
      'data': data,
    };
