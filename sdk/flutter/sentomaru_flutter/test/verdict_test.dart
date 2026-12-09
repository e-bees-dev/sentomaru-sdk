import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

String _wire(SentomaruRetry retry) =>
    retry.name.replaceAllMapped(RegExp('[A-Z]'), (m) => '_${m[0]!.toLowerCase()}');

void main() {
  test('shared vectors (verification/sdk/vectors/verdict-v1-vectors.json)', () {
    final file = File('../../../verification/sdk/vectors/verdict-v1-vectors.json');
    final cases = (jsonDecode(file.readAsStringSync()) as Map)['cases'] as List;
    expect(cases.length, greaterThan(50));
    for (final c in cases.cast<Map<String, dynamic>>()) {
      final name = c['name'] as String;
      final got = c.containsKey('error')
          ? SentomaruVerdict.fromErrorCode(c['error'] as String)
          : SentomaruVerdict.fromResponse(c['status'] as int, c['body'], route: c['route'] as String?, presenceExpected: c['presence'] == true);
      final want = c['expect'] as Map<String, dynamic>?;
      if (want == null) {
        expect(got, isNull, reason: name);
        continue;
      }
      expect(got?.outcome.name, want['outcome'], reason: name);
      expect(got?.type?.name, want['type'], reason: name);
      expect(_wire(got!.retry), want['retry'], reason: name);
      expect(got.message() == null, got.type == null, reason: name);
    }
  });

  test('an exception of the plugin reads like its code', () {
    expect(SentomaruVerdict.fromException(const SentomaruException(SentomaruErrorCode.serverRejected, 'x', 'ServerRejected:SUSPENDED'))!.type,
        SentomaruRefusalType.suspended);
    expect(SentomaruVerdict.fromException(const SentomaruException(SentomaruErrorCode.keyInvalidated, 'x'))!.outcome, SentomaruOutcome.reenroll);
    expect(SentomaruVerdict.fromException(const SentomaruException(SentomaruErrorCode.unknown, 'x', 'SUSPENDED', 'RenewalBackoff'))!.type,
        SentomaruRefusalType.suspended);
    expect(SentomaruVerdict.fromException(const SentomaruException(SentomaruErrorCode.cancelled, 'x')), isNull);
  });
}
