import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

void main() {
  group('SentomaruException.nativeCode', () {
    test('keeps the native code the enum does not name (unknown)', () {
      for (final native in ['SignatureFormat', 'InvalidArgument', 'AssetNotFound']) {
        final e = SentomaruException.fromPlatformException(PlatformException(code: native, message: native));
        expect(e.code, SentomaruErrorCode.unknown, reason: native);
        expect(e.nativeCode, native);
      }
    });

    test('keeps the native code of the codes named since 1.0.0-rc.1 (KeyUnavailable, StorageUnavailable)', () {
      for (final entry in {'KeyUnavailable': SentomaruErrorCode.keyUnavailable, 'StorageUnavailable': SentomaruErrorCode.storageUnavailable}.entries) {
        final e = SentomaruException.fromPlatformException(PlatformException(code: entry.key, message: entry.key));
        expect(e.code, entry.value, reason: entry.key);
        expect(e.nativeCode, entry.key);
      }
    });

    test('keeps the reason suffix of named codes', () {
      final e = SentomaruException.fromPlatformException(PlatformException(code: 'ServerRejected:INVALID'));
      expect(e.code, SentomaruErrorCode.serverRejected);
      expect(e.nativeCode, 'ServerRejected:INVALID');
    });

    test('drops free text that is not a code token', () {
      final e = SentomaruException.fromPlatformException(PlatformException(code: 'something went wrong at /data/user/0'));
      expect(e.nativeCode, isNull);
    });

    test('is null when the exception did not come from the platform', () {
      expect(const SentomaruException(SentomaruErrorCode.channelError, 'x').nativeCode, isNull);
    });

    test('toString shows it', () {
      final e = SentomaruException.fromPlatformException(PlatformException(code: 'KeyUnavailable', message: 'KeyUnavailable'));
      expect(e.toString(), contains('native: KeyUnavailable'));
    });
  });
}
