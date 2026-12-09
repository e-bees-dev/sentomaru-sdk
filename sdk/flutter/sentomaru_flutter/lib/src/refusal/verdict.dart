/// One reading of every Sentomaru answer: the gate's HTTP answer or the SDK's own error.
library;

import '../exceptions.dart';
import 'refusal.dart';
import 'refusal_strings.dart';
import 'refusal_table.g.dart';

export 'refusal_table.g.dart' show SentomaruOutcome;

/// What the app does next. Only the server answer decides: local signals and rules in observe mode never change the
/// outcome. No retry, navigation or UI here.
class SentomaruVerdict {
  const SentomaruVerdict._(this.outcome, this.type, this.retry, [this.refusal]);

  final SentomaruOutcome outcome;

  /// Names the text and the reason; null on [SentomaruOutcome.allow].
  final SentomaruRefusalType? type;

  /// The recommended action.
  final SentomaruRetry retry;

  /// The details of the HTTP refusal (support code, wait, suspension end); null for an SDK error or `allow`.
  final SentomaruRefusal? refusal;

  /// The default text, or null when allowed. For overrides use `SentomaruStrings` with [refusal] or [type].
  String? message({String? locale}) {
    final kind = type;
    if (kind == null) return null;
    final read = refusal;
    final strings = SentomaruStrings(locale: locale ?? 'pt-BR');
    return read != null ? strings.message(read) : strings.forType(kind);
  }

  /// Null when the response says nothing about Sentomaru: the app's own error.
  static SentomaruVerdict? fromResponse(int statusCode, Object? body, {String? route, String? retryAfterHeader, bool presenceExpected = false}) {
    if (statusCode < 400) return const SentomaruVerdict._(SentomaruOutcome.allow, null, SentomaruRetry.none);
    final read = SentomaruRefusal.fromResponse(statusCode, body, route: route, retryAfterHeader: retryAfterHeader, presenceExpected: presenceExpected);
    if (read == null) return null;
    return SentomaruVerdict._(gateVerdictOutcomes[read.type.name]!, read.type, read.retry, read);
  }

  /// [code] is the stable code of the platform (`ServerRejected:SUSPENDED`). Null for a cancel or a mistake of the app;
  /// a code this version does not know blocks without retry.
  static SentomaruVerdict? fromErrorCode(String code) {
    (SentomaruOutcome, SentomaruRefusalType)? hit = (SentomaruOutcome.block, SentomaruRefusalType.unknown);
    for (final key in [code, code.split(':').first]) {
      if (gateVerdictLocalCodes.containsKey(key)) {
        hit = gateVerdictLocalCodes[key];
        break;
      }
    }
    if (hit == null) return null;
    return SentomaruVerdict._(hit.$1, hit.$2, gateRefusalRetry[hit.$2.name]!);
  }

  /// The same for the exception the plugin throws.
  static SentomaruVerdict? fromException(SentomaruException error) {
    final name = error.code.name;
    var code = error.nativeCode ?? '${name[0].toUpperCase()}${name.substring(1)}';
    final detail = '${error.details ?? ''}';
    if (error.code == SentomaruErrorCode.serverRejected && !code.contains(':') && detail.startsWith('ServerRejected:')) code = detail;
    if (code == 'RenewalBackoff' && detail.toUpperCase().contains('SUSPENDED')) code = 'RenewalBackoff:SUSPENDED';
    return fromErrorCode(code);
  }
}
