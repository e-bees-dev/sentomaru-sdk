// G14: the pinned `dart:io` HttpClient for code outside Dio (`package:http` wraps it with `IOClient`; the plugin does not
// depend on `package:http`, so the HttpClient itself is what is exercised here). Same lab as pinning_transport_test.dart:
// a throwaway openssl PKI and loopback servers that count every byte they receive; only DNS is replaced.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:sentomaru_flutter/src/pinning/pinning_install.dart' show createSentomaruPinnedHttpClient;

import 'support/pinning_lab.dart';

late LabPki pki;

SentomaruPins _pins({DateTime? now}) => SentomaruPins.fromProfileSection({
      'version': '1',
      'expiration': '2027-03-31',
      'domains': [
        {
          'host': 'lab-pin.test',
          'includeSubdomains': false,
          'pins': [pki['a'].opensslPin],
          'backupPins': [pki['b'].opensslPin],
        }
      ],
    }, clock: () => now ?? DateTime(2027, 3, 30, 12));

HttpClient _client(SentomaruPins pins) {
  final (client, outcome) = createSentomaruPinnedHttpClient(pins,
      context: pki.clientContext(),
      platformSupported: true,
      connector: loopbackConnector,
      tlsConnector: loopbackTlsConnector);
  expect(outcome, SentomaruPinningInstall.installed);
  return client;
}

/// A POST carrying a token and a body: if any of it leaves, the server's byte counter sees it.
Future<(int, String)> _post(HttpClient client, String url) async {
  final request = await client.postUrl(Uri.parse(url));
  request.headers.set('Authorization', 'Bearer user-token');
  request.headers.contentType = ContentType.json;
  request.write('{"order":1}');
  final response = await request.close();
  return (response.statusCode, await response.transform(utf8.decoder).join());
}

Future<Object> _failure(Future<Object?> call) async {
  try {
    await call;
  } catch (e) {
    return e;
  }
  fail('the request should have failed');
}

String? _reason(Object e) =>
    e is SentomaruException && e.code == SentomaruErrorCode.pinningRefused ? e.details as String? : null;

void main() {
  setUpAll(() async => pki = await LabPki.create());
  tearDownAll(() => pki.dispose());

  for (final key in ['a', 'b']) {
    test('pinned host, leaf key ${key == 'a' ? 'in pins' : 'in backupPins'} -> the request is sent and answered', () async {
      final server = await CountingServer.tls(pki[key].serverContext());
      addTearDown(server.close);
      final client = _client(_pins());
      addTearDown(client.close);

      final (status, body) = await _post(client, 'https://lab-pin.test:${server.port}/v1/ping');

      expect(status, 200);
      expect(body, 'ok');
      expect(server.text.toString(), contains('Bearer user-token'));
    });
  }

  test('pinned host, valid chain for a key not pinned -> refused, one event, ZERO request bytes at the server', () async {
    final server = await CountingServer.tls(pki['x'].serverContext());
    addTearDown(server.close);
    final pins = _pins();
    final events = <SentomaruTransportEvent>[];
    pins.events.listen(events.add);
    final client = _client(pins);
    addTearDown(client.close);

    final e = await _failure(_post(client, 'https://lab-pin.test:${server.port}/v1/ping'));

    expect(_reason(e), 'pin_mismatch');
    await eventually(() => server.connections == 1);
    expect(server.connections, 1, reason: 'the handshake reached the server');
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(server.bytes, 0, reason: 'no byte of the request (line, headers, body) may reach the peer');
    expect(events.map((e) => (e.reason, e.host)), [(SentomaruTransportEventReason.pinMismatch, 'lab-pin.test')]);
  });

  test('http to a pinned host -> refused before connecting', () async {
    final server = await CountingServer.plain();
    addTearDown(server.close);
    final client = _client(_pins());
    addTearDown(client.close);

    final e = await _failure(_post(client, 'http://lab-pin.test:${server.port}/v1/ping'));

    expect(_reason(e), 'cleartext');
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(server.connections, 0);
  });

  test('host outside the section -> any key the trust accepts passes', () async {
    final server = await CountingServer.tls(pki['x'].serverContext());
    addTearDown(server.close);
    final client = _client(_pins());
    addTearDown(client.close);

    final (status, _) = await _post(client, 'https://other.test:${server.port}/v1/ping');

    expect(status, 200);
  });

  test('after the expiration the pinned host goes back to the trust of the context (fail open by design)', () async {
    final server = await CountingServer.tls(pki['x'].serverContext());
    addTearDown(server.close);
    final client = _client(_pins(now: DateTime(2027, 3, 31, 0, 0, 1)));
    addTearDown(client.close);

    final (status, _) = await _post(client, 'https://lab-pin.test:${server.port}/v1/ping');

    expect(status, 200);
  });

  test('outside Android: unsupportedPlatform and a plain HttpClient (negative control: the unpinned key passes)', () async {
    final server = await CountingServer.tls(pki['x'].serverContext());
    addTearDown(server.close);
    final (client, outcome) = createSentomaruPinnedHttpClient(_pins(),
        context: pki.clientContext(), onBadCertificate: (cert, host, port) => true, platformSupported: false);
    addTearDown(client.close);

    expect(outcome, SentomaruPinningInstall.unsupportedPlatform);
    // 127.0.0.1 is not in the lab SANs: only the app's callback lets it through, which shows it was carried over.
    final (status, _) = await _post(client, 'https://127.0.0.1:${server.port}/v1/ping');
    expect(status, 200);
    expect(server.text.toString(), contains('Bearer user-token'));
  });

  test('the public entry point exists and, on the host running the tests (not Android), does not pin', () {
    final (client, outcome) = sentomaruPinnedHttpClient(_pins());
    addTearDown(client.close);
    expect(outcome, Platform.isAndroid ? SentomaruPinningInstall.installed : SentomaruPinningInstall.unsupportedPlatform);
  });
}
