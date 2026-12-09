/// #638: what a refusal of the mobile gate means (contract gate-refusals-v1).
library;

import 'dart:convert';

import 'refusal_table.g.dart';

export 'refusal_table.g.dart' show SentomaruRefusalType, SentomaruRetry;

/// A refusal read from an HTTP response. Never carries a policy reason code, a rule id or the raw body.
class SentomaruRefusal {
  const SentomaruRefusal._({
    required this.type,
    required this.retry,
    required this.httpStatus,
    this.serverCode,
    this.challengeKind,
    this.route,
    this.suspendedUntil,
    this.retryAfter,
    this.failClosed = false,
  });

  final SentomaruRefusalType type;

  /// What the contract allows doing about it. The interceptor acts on it at most once per request.
  final SentomaruRetry retry;
  final int httpStatus;

  /// The server's closed code, for support. A policy reason code is reported as `policy-denied`.
  final String? serverCode;
  final String? challengeKind;

  /// Request path, without query.
  final String? route;
  final DateTime? suspendedUntil;
  final Duration? retryAfter;

  /// The operation did not run because the check was down.
  final bool failClosed;

  /// `SM-H<status>`, or `SM-CLK` for a wrong device clock.
  String get supportCode => type == SentomaruRefusalType.txClockSkew ? 'SM-CLK' : 'SM-H$httpStatus';

  static final RegExp _kind = RegExp(r'^[a-z0-9_]{1,32}$');
  static final RegExp _reason = RegExp(r'^[A-Z][A-Z0-9_]{2,63}$');
  static final RegExp _code = RegExp(r'^[A-Za-z][A-Za-z0-9_-]{1,63}$');

  /// Null when the response is not a refusal (status below 400, or no code and a status that means nothing alone).
  /// A challenge with kind `presence_signature` (#641, contract v1.25) is [SentomaruRefusalType.presenceRequired].
  /// [presenceExpected]: the operation needs a presence signature and the request went without one; a challenge with no
  /// kind is then also [SentomaruRefusalType.presenceRequired] (fallback for a server older than v1.25, which does not say so).
  /// An unknown code is [SentomaruRefusalType.unknown]; this never throws. [body] may be a map, a JSON string or bytes.
  static SentomaruRefusal? fromResponse(int statusCode, Object? body, {String? route, String? retryAfterHeader, bool presenceExpected = false}) {
    if (statusCode < 400) return null;
    final map = _asMap(body);
    final path = route?.split('?').first;
    final seconds = int.tryParse(retryAfterHeader ?? '') ?? (map['retryAfterSeconds'] is int ? map['retryAfterSeconds'] as int : null);
    final wait = seconds == null || seconds < 0 || seconds > 86400 ? null : Duration(seconds: seconds);
    final raw = map['code'] ?? map['error'];
    if (raw is! String || raw.isEmpty) {
      final byStatus = gateRefusalStatusOnly['$statusCode'];
      return byStatus == null
          ? null
          : SentomaruRefusal._(type: byStatus, retry: gateRefusalRetry[byStatus.name]!, httpStatus: statusCode, route: path, retryAfter: wait);
    }
    var type = _routeRule(raw, path) ?? gateRefusalCodes[raw];
    String? serverCode = _code.hasMatch(raw) ? raw : null;
    if (type == null && statusCode == 403 && _reason.hasMatch(raw)) {
      type = SentomaruRefusalType.policyDenied;
      for (final entry in gateRefusalReasonPrefixes.entries) {
        if (raw.startsWith(entry.key)) type = entry.value;
      }
      serverCode = 'policy-denied';
    }
    type ??= SentomaruRefusalType.unknown;
    var retry = gateRefusalRetry[type.name]!;
    String? challengeKind;
    if (raw == 'challenge-required') {
      final kind = map['challengeKind'];
      challengeKind = kind is String && _kind.hasMatch(kind) ? kind : null;
      if (challengeKind == 'step_up') {
        type = SentomaruRefusalType.stepUpRequired;
        retry = gateRefusalRetry[type.name]!;
      } else if (challengeKind == 'app_update') {
        type = SentomaruRefusalType.updateRequired;
        retry = gateRefusalRetry[type.name]!;
      } else if (challengeKind == 'presence_signature' || (challengeKind == null && presenceExpected)) {
        type = SentomaruRefusalType.presenceRequired;
        retry = gateRefusalRetry[type.name]!;
      } else {
        retry = gateRefusalChallengeRetry[challengeKind] ?? retry;
      }
    }
    final until = map['suspendedUntil'];
    return SentomaruRefusal._(
      type: type,
      retry: retry,
      httpStatus: statusCode,
      serverCode: serverCode,
      challengeKind: challengeKind,
      route: path,
      suspendedUntil: until is String ? DateTime.tryParse(until) : null,
      retryAfter: wait,
      failClosed: raw == 'integrity-unavailable',
    );
  }

  static SentomaruRefusalType? _routeRule(String code, String? path) {
    if (path == null) return null;
    final lower = path.replaceAll(RegExp(r'/+$'), '').toLowerCase();
    for (final (ruleCode, suffix, type) in gateRefusalRouteRules) {
      if (ruleCode == code && lower.endsWith(suffix)) return type;
    }
    return null;
  }

  static Map<dynamic, dynamic> _asMap(Object? body) {
    try {
      if (body is Map) return body;
      if (body is List<int>) return _asMap(utf8.decode(body, allowMalformed: true));
      if (body is String && body.length <= 8192) {
        final decoded = jsonDecode(body);
        if (decoded is Map) return decoded;
      }
    } on FormatException {
      // Not JSON: no code.
    }
    return const {};
  }
}
