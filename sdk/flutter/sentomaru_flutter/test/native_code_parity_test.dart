// Parity of the error codes the two native SDKs can send over the channel with the Dart enum (1.0.0-rc.1).
// The sources are read as text, so a code added to Android (sdk/android) or iOS (sdk/ios) without a decision here fails:
// either `SentomaruErrorCode.fromString` names it, or it is in the pinned list of the codes the plugin keeps as `unknown`
// (token in `nativeCode`). Both platforms must be able to send KeyUnavailable and StorageUnavailable.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

void main() {
  const repo = '../../..';

  String read(String rel) => File('$repo/$rel').readAsStringSync();

  List<String> walk(String dir, String ext) => [
    for (final e in Directory('$repo/$dir').listSync(recursive: true))
      if (e is File && e.path.endsWith(ext)) e.path,
  ];

  // Android: `EnrollmentError("X")` and `SentomaruError("X")` in the main sources of the SDK modules.
  final android = <String>{
    for (final path in [...walk('sdk/android/sdk/src/main', '.kt'), ...walk('sdk/android/core/src/main', '.kt')])
      for (final m in RegExp(
        r'(?:EnrollmentError|SentomaruError)\("([A-Za-z]+)"\)',
      ).allMatches(File(path).readAsStringSync()))
        m[1]!,
  };

  // iOS: the `code` of SentomaruError (plain cases; `InvalidRequest:`, `ServerRejected:` and `Unsupported:` carry a reason).
  final ios = <String>{
    for (final m in RegExp(
      r'return "([A-Za-z]+)"',
    ).allMatches(read('sdk/ios/Sources/SentomaruCore/SentomaruError.swift')))
      m[1]!,
  };

  // Codes the plugin does not name: kept as `unknown` with the token in nativeCode (pinned: a change is a decision).
  const keptUnknown = {'SignatureFormat'};

  test('the sources still show the codes this test was written for', () {
    expect(android, containsAll(['NotEnrolled', 'KeyInvalidated', 'KeyUnavailable', 'StorageUnavailable']));
    expect(ios, containsAll(['NotEnrolled', 'KeyInvalidated', 'KeyUnavailable', 'StorageUnavailable']));
  });

  test('every code of Android and iOS is named by the enum, or pinned as kept unknown', () {
    for (final code in {...android, ...ios}) {
      final named = SentomaruErrorCode.fromString(code) != SentomaruErrorCode.unknown;
      expect(named || keptUnknown.contains(code), isTrue, reason: '$code is neither named nor pinned');
      if (keptUnknown.contains(code)) expect(named, isFalse, reason: '$code is named now: take it off the pinned list');
    }
  });

  test('KeyUnavailable and StorageUnavailable come from both platforms and reach their own enum values', () {
    for (final code in ['KeyUnavailable', 'StorageUnavailable']) {
      expect(android, contains(code), reason: 'Android');
      expect(ios, contains(code), reason: 'iOS');
    }
    expect(SentomaruErrorCode.fromString('KeyUnavailable'), SentomaruErrorCode.keyUnavailable);
    expect(SentomaruErrorCode.fromString('StorageUnavailable'), SentomaruErrorCode.storageUnavailable);
  });

  test('the codes only one platform sends are the declared ones', () {
    // Android-only: StrongBox and the renewal backoff are Android concepts. iOS has no code that Android lacks.
    expect(android.difference(ios), {'StrongBoxUnavailable', 'RenewalBackoff'});
    expect(ios.difference(android), isEmpty);
  });
}
