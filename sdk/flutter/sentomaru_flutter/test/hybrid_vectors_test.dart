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
}
