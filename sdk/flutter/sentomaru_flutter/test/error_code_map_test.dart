// The error-code contract of the app SDKs, read from the shared files and checked against the Dart mapping:
//  - contracts/sdk/hybrid-bridge-v1.json `bridgeErrorCodes`: what a channel/bridge layer may reject with;
//  - contracts/sdk/user-message-vectors-v1.json `mobileCodes`: the stable code -> end-user situation map ("A code not listed is null").
// For every code the Dart exception keeps the platform token (nativeCode), never loses the reason suffix, and gives the
// end-user text exactly when the vector says the code is a block.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

void main() {
  final bridge =
      jsonDecode(File('../../../contracts/sdk/hybrid-bridge-v1.json').readAsStringSync()) as Map<String, dynamic>;
  final messages =
      jsonDecode(File('../../../contracts/sdk/user-message-vectors-v1.json').readAsStringSync())
          as Map<String, dynamic>;
  final mobile = ((messages['mobileCodes'] as Map)['map'] as Map).cast<String, String?>();

  SentomaruException of(String code) =>
      SentomaruException.fromPlatformException(PlatformException(code: code, message: 'm'));

  // Codes of the contract that the plugin names in its enum (the same word, lower camel), and the ones it leaves to
  // `unknown` with the platform token kept in nativeCode. A change in either list is a decision, so it is pinned here.
  const named = {
    'Cancelled': SentomaruErrorCode.cancelled,
    'ChannelError': SentomaruErrorCode.channelError,
    'ConfigurationError': SentomaruErrorCode.configurationError,
    'NoActivity': SentomaruErrorCode.noActivity,
    'NotInitialized': SentomaruErrorCode.notInitialized,
    'InvalidRequest:PARAMS': SentomaruErrorCode.invalidRequest,
  };
  const unnamedBridgeCodes = ['InvalidArgument', 'AssetNotFound'];

  test('every code of bridgeErrorCodes is either named by the plugin or kept as nativeCode under unknown', () {
    final codes = (bridge['bridgeErrorCodes'] as List).cast<String>();
    expect(codes.toSet(), {
      ...named.keys,
      ...unnamedBridgeCodes,
    }, reason: 'the contract list changed: decide each new code');
    for (final c in codes) {
      final e = of(c);
      expect(e.nativeCode, c, reason: c);
      expect(e.code, named[c] ?? SentomaruErrorCode.unknown, reason: c);
    }
  });

  test(
    'every code of mobileCodes keeps its token, and the exception gives the end-user text exactly when the vector says block',
    () {
      final gaps = <String>[];
      mobile.forEach((code, situation) {
        // PinningRefused never comes from the platform: the Dart transport raises it (checked below).
        if (code == 'PinningRefused') return;
        final e = of(code);
        expect(e.nativeCode, code, reason: code);
        final text = e.userMessage(locale: 'en');
        if ((text != null) != (situation != null)) gaps.add(code);
      });
      // KeyUnavailable and StorageUnavailable are named (appended to the enum): no code of the shared map is left without text.
      expect(gaps, isEmpty);
    },
  );

  test(
    'KeyUnavailable and StorageUnavailable map to their own codes, keep the token and give the attestation_failed text',
    () {
      for (final c in ['KeyUnavailable', 'StorageUnavailable']) {
        final e = of(c);
        expect(e.code.name, c[0].toLowerCase() + c.substring(1), reason: c);
        expect(e.nativeCode, c, reason: c);
        expect(mobile[c], 'attestation_failed');
        expect(
          e.userMessage(locale: 'en'),
          SentomaruUserMessage.forCode('KeyInvalidated', locale: 'en'),
          reason: c,
        );
        expect(e.userMessage(locale: 'pt-BR'), isNotNull, reason: c);
      }
    },
  );

  test('PinningRefused is raised by the Dart transport and gives the text of the vector', () {
    const e = SentomaruException(SentomaruErrorCode.pinningRefused, 'pin');
    expect(mobile['PinningRefused'], 'unavailable');
    expect(e.userMessage(locale: 'en'), SentomaruUserMessage.forCode('PinningRefused', locale: 'en'));
    expect(e.userMessage(locale: 'en'), isNotNull);
  });

  test('a ServerRejected or Unsupported reason keeps its suffix in details and picks the situation of the vector', () {
    for (final entry in mobile.entries.where(
      (e) => e.key.startsWith('ServerRejected:') || e.key.startsWith('Unsupported:'),
    )) {
      final e = of(entry.key);
      expect(e.details, entry.key, reason: entry.key);
      expect(
        e.userMessage(locale: 'en'),
        SentomaruUserMessage.forCode(entry.key, locale: 'en'),
        reason: entry.key,
      );
    }
  });

  test('a code the shared map does not list gives nothing and never throws', () {
    for (final c in ['SomethingNew', 'Unknown', '', '  ', 'free text with spaces and a secret=abc123']) {
      final e = of(c);
      expect(e.code, SentomaruErrorCode.unknown, reason: c);
      expect(e.userMessage(locale: 'en'), isNull, reason: c);
    }
    expect(of('free text with spaces and a secret=abc123').nativeCode, isNull, reason: 'free text is dropped');
  });
}
