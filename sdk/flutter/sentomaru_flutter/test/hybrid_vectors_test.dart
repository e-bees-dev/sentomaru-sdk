// The shared wire vectors (contracts/sdk/hybrid-bridge-v1-vectors.json: written once, read by Android, Cordova, Capacitor,
// React Native and .NET) read by the Flutter plugin too: a snapshot built from each vector reply goes out as the header
// value the vector expects (state in capitals, `detail`, instants with milliseconds, the catalog version of the file).
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

void main() {
  final vectors =
      jsonDecode(File('../../../contracts/sdk/hybrid-bridge-v1-vectors.json').readAsStringSync())
          as Map<String, Object?>;

  String ms(String instant) => DateTime.parse(instant).toUtc().toIso8601String();

  SignalsSnapshot snapshotOf(Map<String, Object?> reply) => SignalsSnapshot(
    collectedAt: DateTime.parse(reply['collectedAt']! as String),
    durationMs: reply['durationMs']! as int,
    observations: [
      for (final o in (reply['observations']! as List).cast<Map<String, Object?>>())
        SignalObservation(
          capabilityId: o['capabilityId']! as String,
          version: o['version']! as String,
          state: SignalState.fromString(o['state'] as String?),
          source: o['source']! as String,
          observedAt: DateTime.parse(o['observedAt']! as String),
          data: ((o['data'] ?? const <String, Object?>{}) as Map).cast<String, String>(),
        ),
    ],
  );

  test('the vector file still has the sizes this reader was written for', () {
    expect((vectors['snapshots']! as List).length, greaterThanOrEqualTo(4));
    expect((vectors['screenCapture']! as List).length, greaterThanOrEqualTo(8));
  });

  test('the catalog version of the plugin is the one of the vectors', () {
    expect(SentomaruSignalsCatalog.version, vectors['catalogVersion']);
  });

  test('the header built from each vector reply carries exactly the observations of the vector', () {
    final cases = [
      for (final s in (vectors['snapshots']! as List).cast<Map<String, Object?>>())
        (s['name']! as String, s['observations']! as List, s['reply']! as Map<String, Object?>),
      for (final c in (vectors['screenCapture']! as List).cast<Map<String, Object?>>())
        (c['name']! as String, [c['observation']], c['reply']! as Map<String, Object?>),
    ];
    for (final (name, expected, reply) in cases) {
      final header = jsonDecode(snapshotOf(reply).toJson()) as Map<String, Object?>;
      expect(header['catalogVersion'], vectors['catalogVersion'], reason: name);
      expect(header['collectedAt'], ms(reply['collectedAt']! as String), reason: name);
      expect(header['durationMs'], reply['durationMs'], reason: name);
      final want = [
        for (final o in expected.cast<Map<String, Object?>>()) {...o, 'observedAt': ms(o['observedAt']! as String)},
      ];
      expect(header['observations'], want, reason: name);
    }
  });

  // w220-18: the iOS replies to `reattest` (what the native core sends for each answer of the submit route) are read by the
  // same parser as Android's.
  test('reattestationReplies: every iOS reply of the vectors parses into the outcome it names', () {
    final replies = (vectors['reattestationReplies']! as List).cast<Map<String, Object?>>();
    expect(replies.length, greaterThanOrEqualTo(11));
    for (final vector in replies) {
      final name = vector['name']! as String;
      final reply = Map<String, Object?>.from(vector['reply']! as Map);
      if (reply['result'] is Map) {
        reply['result'] = {
          for (final e in (reply['result']! as Map).entries)
            e.key as String: switch (e.value) {
              '{challengeId}' => '5f0c7a9e-3b2d-4e1f-8a6c-9d7e2b1f0a34',
              '{installationId}' => '0b8f2a7e-6d1c-4f7a-9e3b-2c5d8a1f4e60',
              final other => other,
            },
        };
      }
      final outcome = ReattestationOutcome.fromPlatform(reply);
      switch (reply['outcome']) {
        case 'completed':
          final done = outcome as ReattestationCompleted;
          final result = reply['result']! as Map;
          expect(done.result.hardwareStatus, result['hardwareStatus'], reason: name);
          expect(done.result.attestationStatus, result['attestationStatus'], reason: name);
          expect(done.result.attestationReason, result['attestationReason'], reason: name);
          expect(done.result.buildMatchReason, result['buildMatchReason'], reason: name);
          expect(done.result.replayed, result['replayed'], reason: name);
        case 'notNow':
          final wait = outcome as ReattestationNotNow;
          expect(wait.retryAfter, Duration(milliseconds: reply['retryAfterMs']! as int), reason: name);
          expect(wait.reason, isNot(ReattestationWait.unknown), reason: name);
        case 'refused':
          final refused = outcome as ReattestationRefused;
          expect(refused.code, reply['code'], reason: name);
          expect(refused.status, reply['status'], reason: name);
        default:
          fail('$name: unknown outcome');
      }
    }
  });
}
