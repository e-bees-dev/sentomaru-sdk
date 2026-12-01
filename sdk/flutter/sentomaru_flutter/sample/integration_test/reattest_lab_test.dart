// Item 35, step 2 (local lab, opt-in, never in CI): the Flutter plugin's reattest() on a real device, end to end against
// the rasp-lab host (the Sentomaru.AspNetCore adapter) and the C-06 cluster. Run only by
// verification/run_item35_flutter_device.py, which builds the DEBUG sample with -Psentomaru.labTls (a network security
// config that trusts the lab certificate for 127.0.0.1, reached through adb reverse) and seeds the scope and the policy
// (`challenge` + `challengeKind: reattest` on concluir_pedido). The native SDK sends enrollment and both reattestation
// steps (system trust + that config). The Dart side only reaches the host through Dio, with a bad-certificate callback
// limited to 127.0.0.1:8443 (dart:io does not read the network security config).
// Reports nothing but pass/fail; the server side of the proof is read from the database by the runner.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

const _host = '127.0.0.1';
const _port = 8443;
const _base = 'https://$_host:$_port';
const _scope = '/integrity/v1/ebees/rasp-lab/hml';
const _routes = '$_base$_scope/reattestations';
const _config = SentomaruConfig(
  organization: 'ebees',
  app: 'rasp-lab',
  environment: 'hml',
  enrollmentUrl: '$_base$_scope/installations',
  allowedHosts: {_host},
  reattestation: SentomaruReattestationConfig(challengeUrl: '$_routes/challenges', submitUrl: _routes),
);
// The lab login of the host (`X-Lab-Auth-Age-Seconds`): recent, so only the reattest rule can challenge.
const _loginAge = {'X-Lab-Auth-Age-Seconds': '30'};

Dio _dio() => Dio(BaseOptions(validateStatus: (_) => true, connectTimeout: const Duration(seconds: 20)))
  ..httpClientAdapter = IOHttpClientAdapter(
    createHttpClient: () => HttpClient()..badCertificateCallback = (cert, host, port) => host == _host && port == _port,
  );

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('FLT-device item 35: 401 reattest -> reattest() -> retry 200', (tester) async {
    final client = SentomaruClient();
    await client.reset().catchError((_) {});
    await client.initialize(_config);
    final events = <SentomaruSignalEvent>[];
    final subscription = client.signalEvents.listen(events.add);
    try {
      // Challenge for the lab login, then the enrollment sent by the native transport.
      final issued = await _dio().post<Map<String, dynamic>>('$_base/integrity/challenges',
          data: Uint8List.fromList(utf8.encode('{}')),
          options: Options(contentType: 'application/json', headers: _loginAge));
      expect(issued.statusCode, 201);
      final body = issued.data!;
      final grant = await client.enroll(EnrollmentChallenge(
        id: (body['challengeId'] ?? body['id']) as String,
        token: (body['challenge'] ?? body['token']) as String,
        expiresAt: DateTime.parse(body['expiresAt'] as String),
        attestationChallenge: base64Decode(body['attestationChallenge'] as String),
      ));
      expect(grant.hardwareStatus, 'hardware');
      expect(await client.state(), InstallationState.enrolled);

      final dio = _dio()
        ..addSentomaru(client,
            routes: SentomaruRoutes(hosts: [_host], routes: [SentomaruRoute('/pedidos/*/concluir', 'concluir_pedido')]));
      Future<Response<dynamic>> operation() async {
        final snapshot = await client.collectSignalsSnapshot(rasp: true);
        return dio.post<dynamic>('$_base/pedidos/lab-reattest/concluir',
            data: <String, dynamic>{},
            options: Options(contentType: 'application/json', headers: _loginAge, extra: {'sentomaru_signals': snapshot.toJson()}));
      }

      // 1) The adapter challenges with kind reattest; the plugin reports it as an event.
      final first = await operation();
      expect(first.statusCode, 401);
      expect((first.data as Map)['code'], 'challenge-required');
      expect((first.data as Map)['challengeKind'], 'reattest');
      await Future<void>.delayed(const Duration(milliseconds: 300));
      expect(events.any((e) => e.isReattestChallenge), isTrue, reason: 'server_response event reattest');

      // 2) The app reattests once (native: challenge + Keystore Key Attestation chain, system trust + lab config).
      final outcome = await client.reattest();
      expect(outcome, isA<ReattestationCompleted>(), reason: outcome.runtimeType.toString());
      final result = (outcome as ReattestationCompleted).result;
      expect(result.hardwareStatus, 'hardware');
      expect(result.attestationStatus, 'verified');
      expect(result.replayed, isFalse);

      // 3) The same operation once more, new nonce and snapshot: the server read the reattestation.
      final retry = await operation();
      expect(retry.statusCode, 200);
    } finally {
      await subscription.cancel();
      await client.reset().catchError((_) {});
    }
  });
}
