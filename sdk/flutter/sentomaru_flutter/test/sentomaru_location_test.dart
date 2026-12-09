import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

import 'sentomaru_dio_interceptor_test.dart' show EchoHttpClientAdapter, InterceptorFakePlatform;

const testConfig = SentomaruConfig(
  organization: 'ebees',
  app: 'example-app',
  environment: 'dev',
  enrollmentUrl: 'https://api.ebees.com.br/enroll',
  allowedHosts: {'api.ebees.com.br'},
);

/// Geo: the opt-in `x-sentomaru-location` header (format, 128-byte limit, off by default, nothing stored).
void main() {
  group('format and limit', () {
    test('the contract json', () {
      expect(encodeLocationHeader(const SentomaruLocationFix(latitude: -23.55, longitude: -46.63, accuracyMeters: 25)),
          '{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}');
    });

    test('accuracy rounds up and is optional; five decimals, plain notation', () {
      expect(encodeLocationHeader(const SentomaruLocationFix(latitude: 1, longitude: 2.5, accuracyMeters: 12.2)),
          '{"latitude":1,"longitude":2.5,"accuracyMeters":13}');
      expect(encodeLocationHeader(const SentomaruLocationFix(latitude: 1, longitude: 2)), '{"latitude":1,"longitude":2}');
      expect(encodeLocationHeader(const SentomaruLocationFix(latitude: 0.000012, longitude: -0.000012, accuracyMeters: 0)),
          '{"latitude":0.00001,"longitude":-0.00001,"accuracyMeters":0}');
      expect(encodeLocationHeader(const SentomaruLocationFix(latitude: -0.0000001, longitude: 0)), '{"latitude":0,"longitude":0}');
    });

    test('worst case stays within 128 bytes', () {
      final value = encodeLocationHeader(
          const SentomaruLocationFix(latitude: -89.12345, longitude: -179.12345, accuracyMeters: 99999.5))!;
      expect(utf8.encode(value).length, lessThanOrEqualTo(SentomaruLocationSharing.maxHeaderBytes));
      expect(SentomaruLocationSharing.maxHeaderBytes, 128);
    });

    test('out of range or not finite is left out', () {
      for (final fix in const [
        SentomaruLocationFix(latitude: 90.1, longitude: 0),
        SentomaruLocationFix(latitude: -90.1, longitude: 0),
        SentomaruLocationFix(latitude: 0, longitude: 180.1),
        SentomaruLocationFix(latitude: 0, longitude: -180.1),
        SentomaruLocationFix(latitude: double.nan, longitude: 0),
        SentomaruLocationFix(latitude: 0, longitude: double.infinity),
        SentomaruLocationFix(latitude: 0, longitude: 0, accuracyMeters: -1),
        SentomaruLocationFix(latitude: 0, longitude: 0, accuracyMeters: 100001),
        SentomaruLocationFix(latitude: 0, longitude: 0, accuracyMeters: double.nan),
      ]) {
        expect(encodeLocationHeader(fix), isNull);
      }
    });
  });

  group('sharing', () {
    test('operations limit the header; a failing source costs only the header', () async {
      final sharing = SentomaruLocationSharing(() async => const SentomaruLocationFix(latitude: 1, longitude: 2),
          operations: {'evaluate'});
      expect(await sharing.headerFor('evaluate'), isNotNull);
      expect(await sharing.headerFor('submit'), isNull);
      expect(await SentomaruLocationSharing(() async => throw StateError('boom')).headerFor('evaluate'), isNull);
      expect(await SentomaruLocationSharing(() async => null).headerFor('evaluate'), isNull);
    });
  });

  group('on the wire (Dio interceptor)', () {
    late InterceptorFakePlatform platform;
    late SentomaruClient client;
    late EchoHttpClientAdapter adapter;

    setUp(() async {
      platform = InterceptorFakePlatform();
      client = SentomaruClient(platform: platform);
      await client.initialize(testConfig);
      adapter = EchoHttpClientAdapter();
    });

    Dio dioWith(SentomaruLocationSharing? location) =>
        Dio()..httpClientAdapter = adapter..addSentomaru(client, location: location);

    Future<void> post(Dio dio, [Map<String, dynamic> extra = const {}]) => dio.post('https://api.ebees.com.br/v1/evaluations',
        data: {'a': 1}, options: Options(headers: {'x-sentomaru-operation': 'evaluate', ...extra}));

    test('absent by default', () async {
      await post(dioWith(null));
      expect(adapter.lastRequest!.headers.keys.map((k) => k.toLowerCase()), isNot(contains('x-sentomaru-location')));
    });

    test('sharing off covers a header the caller set on its own', () async {
      await post(dioWith(null), {'x-sentomaru-location': 'caller'});
      expect(adapter.lastRequest!.headers['x-sentomaru-location'], 'caller');
      expect((platform.signedCalls.single['optional'] as Map<String, String>)['x-sentomaru-location'], 'caller');
    });

    test('present with opt in, signed, and the caller copy is replaced', () async {
      final dio = dioWith(SentomaruLocationSharing(
          () async => const SentomaruLocationFix(latitude: -23.55, longitude: -46.63, accuracyMeters: 25)));
      await post(dio, {'X-Sentomaru-Location': 'spoof'});
      expect(adapter.lastRequest!.headers['x-sentomaru-location'], '{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}');
      expect(adapter.lastRequest!.headers.keys.where((k) => k.toLowerCase() == 'x-sentomaru-location').length, 1);
      final optional = platform.signedCalls.single['optional'] as Map<String, String>;
      expect(optional['x-sentomaru-location'], '{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}');
    });

    test('opt in without a position sends nothing and drops the caller copy', () async {
      await post(dioWith(SentomaruLocationSharing(() async => null)), {'x-sentomaru-location': 'spoof'});
      expect(adapter.lastRequest!.headers.keys.map((k) => k.toLowerCase()), isNot(contains('x-sentomaru-location')));
    });

    test('permission denied or revoked: no header, not signed, no old value', () async {
      var granted = false;
      final dio = dioWith(SentomaruLocationSharing(
          () async => granted ? const SentomaruLocationFix(latitude: 1, longitude: 2) : null));
      for (final state in [false, true, false]) {
        granted = state;
        await post(dio);
        expect(adapter.lastRequest!.headers.containsKey('x-sentomaru-location'), state);
        expect((platform.signedCalls.last['optional'] as Map<String, String>? ?? const {}).containsKey('x-sentomaru-location'), state);
      }
    });

    test('the position is read anew for every request and kept only in memory', () async {
      var n = 0;
      final dio = dioWith(SentomaruLocationSharing(() async => SentomaruLocationFix(latitude: (++n).toDouble(), longitude: 0)));
      await post(dio);
      final first = adapter.lastRequest!.headers['x-sentomaru-location'];
      await post(dio);
      expect(adapter.lastRequest!.headers['x-sentomaru-location'], isNot(first));
      expect(n, 2);
    });
  });
}
