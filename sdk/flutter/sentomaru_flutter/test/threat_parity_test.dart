// Plan 44 (Flutter parity, F1.3 option b): the device threat opt-in, the screen marks and the malware list on the channel.
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('sentomaru_flutter');
  final calls = <MethodCall>[];
  Object? Function(MethodCall)? reply;
  final snapshot = {'collectedAt': '2026-12-02T10:00:00Z', 'durationMs': 1, 'observations': <Object?>[]};

  setUp(() {
    calls.clear();
    reply = (_) => snapshot;
    SentomaruFlutterPlatform.instance = MethodChannelSentomaruFlutter();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return reply?.call(call);
    });
  });
  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);
  });

  test('deviceThreat goes to Android with the app lists and is absent otherwise', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    await MethodChannelSentomaruFlutter().collectSignalsSnapshot();
    await MethodChannelSentomaruFlutter().collectSignalsSnapshot(
        deviceThreat: DeviceThreatSignals(riskyAccessibilityPackages: ['com.example.risky']), screen: true);
    expect(calls[0].arguments.containsKey('deviceThreat'), isFalse);
    expect(calls[1].arguments['deviceThreat'],
        {'riskyAccessibilityPackages': ['com.example.risky'], 'knownInputMethodPackages': <String>[]});
    expect(calls[1].arguments['screen'], isTrue);
  });

  test('plan 44: virtualized goes to Android and iOS through the client, and only when asked', () async {
    for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
      debugDefaultTargetPlatformOverride = platform;
      calls.clear();
      await SentomaruClient().collectSignalsSnapshot();
      await SentomaruClient().collectSignalsSnapshot(virtualized: true);
      expect(calls[0].arguments.containsKey('virtualized'), isFalse, reason: '$platform');
      expect(calls[1].arguments['virtualized'], isTrue, reason: '$platform');
    }
  });

  test('w220-19: nativeHook goes to iOS only when asked, and never to Android', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    await MethodChannelSentomaruFlutter().collectSignalsSnapshot();
    await MethodChannelSentomaruFlutter().collectSignalsSnapshot(nativeHook: true);
    expect(calls[0].arguments.containsKey('nativeHook'), isFalse);
    expect(calls[1].arguments['nativeHook'], isTrue);
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    await MethodChannelSentomaruFlutter().collectSignalsSnapshot(nativeHook: true);
    expect(calls[2].arguments.containsKey('nativeHook'), isFalse);
  });

  test('the app lists are never sent to iOS: only the request for the group goes', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    await MethodChannelSentomaruFlutter().collectSignalsSnapshot(deviceThreat: DeviceThreatSignals());
    expect(calls.single.arguments['deviceThreat'], isEmpty);
  });

  test('a value that is not a package name is refused before the channel', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    for (final bad in ['', 'nodot', 'a..b', 'com.example.app/.Service', '1a.b']) {
      await expectLater(
        MethodChannelSentomaruFlutter().collectSignalsSnapshot(deviceThreat: DeviceThreatSignals(knownInputMethodPackages: [bad])),
        throwsA(isA<SentomaruException>().having((e) => e.code, 'code', SentomaruErrorCode.configurationError)),
      );
    }
    expect(calls, isEmpty);
  });

  test('markScreen and unmarkScreen reach Android with a valid id only', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    reply = (_) => null;
    final client = SentomaruClient();
    await client.markScreen('checkout');
    await client.markScreen('cart', secure: false);
    await client.unmarkScreen('checkout');
    expect(calls.map((c) => c.method), ['markScreen', 'markScreen', 'unmarkScreen']);
    expect(calls[0].arguments, {'screen': 'checkout', 'secure': true});
    expect(calls[1].arguments, {'screen': 'cart', 'secure': false});
    for (final bad in ['Checkout', 'pay-1', '', 'a' * 33]) {
      await expectLater(client.markScreen(bad),
          throwsA(isA<SentomaruException>().having((e) => e.code, 'code', SentomaruErrorCode.configurationError)));
    }
    expect(calls, hasLength(3));
  });

  test('on iOS markScreen/unmarkScreen reach the channel while updateMalwareList is a no-op', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    reply = (_) => null;
    final client = SentomaruClient();
    await client.markScreen('checkout');
    await client.markScreen('cart', secure: false);
    await client.unmarkScreen('checkout');
    await client.updateMalwareList('{}', Uint8List(4));
    expect(calls.map((c) => c.method), ['markScreen', 'markScreen', 'unmarkScreen']);
    expect(calls[0].arguments, {'screen': 'checkout', 'secure': true});
    expect(calls[1].arguments, {'screen': 'cart', 'secure': false});
    expect(calls[2].arguments, {'screen': 'checkout'});
  });

  test('on desktop platforms the marks and the list are nothing (and never reach the channel)', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    final client = SentomaruClient();
    await client.markScreen('checkout');
    await client.unmarkScreen('checkout');
    await client.updateMalwareList('{}', Uint8List(4));
    expect(calls, isEmpty);
  });

  test('updateMalwareList sends the JSON and the key bytes; a refusal is a configuration error', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    reply = (_) => null;
    await SentomaruClient().updateMalwareList('{"format":"sentomaru-malware-list-v1"}', Uint8List.fromList([1, 2, 3]));
    expect(calls.single.method, 'updateMalwareList');
    expect(calls.single.arguments['json'], '{"format":"sentomaru-malware-list-v1"}');
    expect(calls.single.arguments['publicKey'], Uint8List.fromList([1, 2, 3]));
    reply = (_) => throw PlatformException(code: 'ConfigurationError', message: 'Malware list refused');
    await expectLater(SentomaruClient().updateMalwareList('{}', Uint8List(1)),
        throwsA(isA<SentomaruException>().having((e) => e.code, 'code', SentomaruErrorCode.configurationError)));
  });
}
