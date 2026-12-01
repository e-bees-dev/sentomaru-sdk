import 'package:flutter/services.dart';

import 'user_message.dart';

/// Categorized error codes per Decision E7.
///
/// Ensures failure states are recoverable, categorized, and typed.
/// Raw unhandled platform exceptions must never leak to consumers.
enum SentomaruErrorCode {
  /// The Dart [SentomaruClient] of this isolate was never initialized (boot, background isolate, hot restart).
  notInitialized,

  /// Required configuration (organization/app/environment/allowlist/enrollment URL) is missing or invalid.
  configurationError,
  notEnrolled,
  enrollmentRequired,
  keyInvalidated,
  strongBoxUnavailable,
  challengeExpired,
  networkUnavailable,
  serverRejected,
  noActivity,
  cancelled,
  hostNotAllowed,
  bodyTooLarge,
  invalidRequest,
  channelError,
  unknown,

  /// `renewSession` was not attempted: the backoff of the previous failed renewal is still running (5 s, 15 s, then
  /// 60 s after consecutive suspensions, `ServerRejected:SUSPENDED`; 60 s otherwise). The grant is unchanged; try
  /// again later. Last on purpose: the ordinals of the older values do not change.
  renewalBackoff,

  /// D-04d (contract v1.6): `401 predecessor-invalid` on [SentomaruClient.rotate]: the server refused to re-enroll this
  /// installation with the current key (quarantined, already replaced, another subject/tenant, or a proof that does
  /// not verify). Rotating again cannot succeed: call `reset()` and then `enroll()`, which creates a NEW installation
  /// (new code, no name or tags, no suspension carried over). Appended last: older ordinals do not change.
  reenrollmentRefused,

  /// C-03a (0.16.0, Dart only): a connection to a host of the `network-pinning` section was refused before any byte of
  /// the request was written. [SentomaruException.details] is the reason: `pin_mismatch` (the leaf key is not pinned),
  /// `proxy` (a pinned host through a proxy cannot be checked) or `cleartext` (http to a pinned host). TLS failures
  /// the platform detects first keep their own `HandshakeException`. Appended last: older ordinals do not change.
  pinningRefused,

  /// D-10b (0.18.0, iOS): a platform capability the installation needs is missing on this device or build, and the
  /// plugin never enrolls without it. [SentomaruException.details] is the native code: `Unsupported:APP_ATTEST` (no App
  /// Attest: simulator, unsupported device, or an app without the App Attest capability) or `Unsupported:SECURE_ENCLAVE`
  /// (no Secure Enclave). Nothing was created or sent. Never thrown on Android. Appended last: older ordinals do not change.
  unsupported,

  /// The platform key store could not give the installation key (Android `KeyUnavailable`; the key exists but cannot be
  /// used now, e.g. the Keystore is locked or the provider failed). Not an app bug: the same end-user situation as
  /// [keyInvalidated] (`attestation_failed`). Appended last: older ordinals do not change. [SentomaruException.nativeCode]
  /// is `KeyUnavailable`.
  keyUnavailable,

  /// The secure storage of the installation state could not be read or written (`StorageUnavailable`). Same end-user
  /// situation as [keyInvalidated] (`attestation_failed`). Appended last, after [keyUnavailable].
  storageUnavailable;

  static SentomaruErrorCode fromString(String? code) {
    if (code == null) return SentomaruErrorCode.unknown;
    final trimmed = code.trim();
    // Kotlin codes carry a reason suffix (`InvalidRequest:PARAMS`, `ServerRejected:INVALID`).
    if (trimmed.startsWith('InvalidRequest:')) return SentomaruErrorCode.invalidRequest;
    if (trimmed.startsWith('ServerRejected:')) return SentomaruErrorCode.serverRejected;
    if (trimmed.startsWith('Unsupported:')) return SentomaruErrorCode.unsupported;
    switch (trimmed) {
      case 'NotInitialized':
        return SentomaruErrorCode.notInitialized;
      case 'ConfigurationError':
        return SentomaruErrorCode.configurationError;
      case 'NotEnrolled':
        return SentomaruErrorCode.notEnrolled;
      case 'EnrollmentRequired':
        return SentomaruErrorCode.enrollmentRequired;
      case 'KeyInvalidated':
        return SentomaruErrorCode.keyInvalidated;
      case 'StrongBoxUnavailable':
        return SentomaruErrorCode.strongBoxUnavailable;
      case 'ChallengeExpired':
        return SentomaruErrorCode.challengeExpired;
      case 'NetworkUnavailable':
        return SentomaruErrorCode.networkUnavailable;
      case 'ServerRejected':
        return SentomaruErrorCode.serverRejected;
      case 'NoActivity':
        return SentomaruErrorCode.noActivity;
      case 'Cancelled':
        return SentomaruErrorCode.cancelled;
      case 'HostNotAllowed':
        return SentomaruErrorCode.hostNotAllowed;
      case 'BodyTooLarge':
        return SentomaruErrorCode.bodyTooLarge;
      case 'InvalidRequest':
        return SentomaruErrorCode.invalidRequest;
      case 'RenewalBackoff':
        return SentomaruErrorCode.renewalBackoff;
      case 'ReenrollmentRefused':
        return SentomaruErrorCode.reenrollmentRefused;
      case 'KeyUnavailable':
        return SentomaruErrorCode.keyUnavailable;
      case 'StorageUnavailable':
        return SentomaruErrorCode.storageUnavailable;
      case 'ChannelError':
        return SentomaruErrorCode.channelError;
      default:
        return SentomaruErrorCode.unknown;
    }
  }
}

/// Typed exception for all Sentomaru SDK operations (Decision E7).
class SentomaruException implements Exception {
  final SentomaruErrorCode code;
  final String message;
  final dynamic details;

  /// The code string the platform sent, as it came (`KeyUnavailable`, `StorageUnavailable`, `SignatureFormat`,
  /// `ServerRejected:INVALID`...), or null when the exception did not come from a platform error. It is what tells apart the
  /// native codes this enum does not name: [SentomaruErrorCode.fromString] maps every unnamed code to
  /// [SentomaruErrorCode.unknown], so without it a Keystore failure and a storage failure look the same ("unknown").
  /// A stable token, never end-user text and never a request value. Diagnostic only: do not branch on codes this enum names.
  final String? nativeCode;

  const SentomaruException(this.code, this.message, [this.details, this.nativeCode]);

  factory SentomaruException.fromPlatformException(PlatformException e) {
    final code = SentomaruErrorCode.fromString(e.code);
    // For ServerRejected the reason (e.g. `ServerRejected:INVALID`) is kept in [details] when the platform sent none;
    // the same for the capability of Unsupported (`Unsupported:APP_ATTEST`, D-10b).
    final keepCode = code == SentomaruErrorCode.serverRejected || code == SentomaruErrorCode.unsupported;
    return SentomaruException(
      code,
      e.message ?? 'Platform error: ${e.code}',
      e.details ?? (keepCode ? e.code : null),
      _token(e.code),
    );
  }

  /// The platform code when it is a short token (`[A-Za-z0-9:_.-]{1,64}`); anything else is dropped so free text never travels.
  static String? _token(String code) => RegExp(r'^[A-Za-z0-9:_.\-]{1,64}$').hasMatch(code) ? code : null;

  factory SentomaruException.channelError(String message, [dynamic details]) {
    return SentomaruException(
      SentomaruErrorCode.channelError,
      message,
      details,
    );
  }

  /// Issue Sentomaru#401: for [SentomaruErrorCode.serverRejected] on Android, the server's own refusal code when the answer carried one
  /// (`hardware-not-proven`, `session-binding-limit`, `enrollment-context`...), so the app can tell the refusals apart when the reason
  /// is `INVALID`. Null when there is none, on iOS, and for every other error. It is a diagnostic token for the app's own logic and
  /// support data, never end-user text: [userMessage] does not change.
  String? get serverCode {
    if (code != SentomaruErrorCode.serverRejected) return null;
    final match = RegExp(r'(?:^|\s)server-code=([a-z][a-z0-9-]{2,63})$').firstMatch(message);
    return match?.group(1);
  }

  /// L18 (28/11): for [SentomaruErrorCode.serverRejected] on Android, the server's `attestationReason` (underscored token such as
  /// `app_id_mismatch`) when the 422 `hardware-not-proven` answer carried one: the bridge writes ` attestation-reason=<token>` in
  /// the message, before `server-code=`. Null when none was carried (older server or bridge), on iOS, and for every other error.
  /// A diagnostic token for the app's own logic and support data, never end-user text: [userMessage] does not change.
  String? get attestationReason {
    if (code != SentomaruErrorCode.serverRejected) return null;
    final match = RegExp(r'(?:^|\s)attestation-reason=([a-z][a-z0-9_]{2,63})(?=\s|$)').firstMatch(message);
    return match?.group(1);
  }

  /// `sdk-user-message-v1`: the text to show the end user when this failure blocks an operation, or null when it is not a block
  /// (cancelled, not initialized, configuration, malformed request...: the app decides). Never carries [code], [message] or [details].
  /// [overrides] maps a resolved language (`pt-BR`, `en`, `es`) to the host's own text; [locale] is a BCP 47 tag (null = `en`).
  String? userMessage({String? locale, Map<String, String>? overrides}) {
    final raw = details is String ? details as String : null;
    final String stable;
    switch (code) {
      case SentomaruErrorCode.serverRejected:
      case SentomaruErrorCode.unsupported:
        stable = raw ?? '';
        break;
      case SentomaruErrorCode.keyInvalidated:
        stable = 'KeyInvalidated';
        break;
      case SentomaruErrorCode.strongBoxUnavailable:
        stable = 'StrongBoxUnavailable';
        break;
      case SentomaruErrorCode.keyUnavailable:
        stable = 'KeyUnavailable';
        break;
      case SentomaruErrorCode.storageUnavailable:
        stable = 'StorageUnavailable';
        break;
      case SentomaruErrorCode.notEnrolled:
        stable = 'NotEnrolled';
        break;
      case SentomaruErrorCode.enrollmentRequired:
        stable = 'EnrollmentRequired';
        break;
      case SentomaruErrorCode.challengeExpired:
        stable = 'ChallengeExpired';
        break;
      case SentomaruErrorCode.networkUnavailable:
        stable = 'NetworkUnavailable';
        break;
      case SentomaruErrorCode.renewalBackoff:
        stable = 'RenewalBackoff';
        break;
      case SentomaruErrorCode.reenrollmentRefused:
        stable = 'ReenrollmentRefused';
        break;
      case SentomaruErrorCode.pinningRefused:
        stable = 'PinningRefused';
        break;
      default:
        return null;
    }
    return SentomaruUserMessage.forCode(stable, locale: locale, overrides: overrides);
  }

  @override
  String toString() {
    final native = nativeCode == null ? '' : ', native: $nativeCode';
    if (details != null) {
      return 'SentomaruException($code: $message, details: $details$native)';
    }
    if (native.isNotEmpty) return 'SentomaruException($code: $message$native)';
    return 'SentomaruException($code: $message)';
  }
}
