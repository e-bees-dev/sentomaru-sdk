import 'refusal.dart';

/// #638: what support needs about one refusal. No body, no reason code, no token, no query string.
class RefusalDiagnosis {
  const RefusalDiagnosis({
    required this.supportCode,
    required this.category,
    required this.occurredAt,
    this.httpStatus,
    this.serverCode,
    this.route,
    this.requestId,
  });

  factory RefusalDiagnosis.of(SentomaruRefusal refusal, {String? requestId, DateTime? now}) => RefusalDiagnosis(
        supportCode: refusal.supportCode,
        category: refusal.type.name.replaceAllMapped(RegExp('[A-Z]'), (m) => '-${m[0]!.toLowerCase()}'),
        occurredAt: (now ?? DateTime.now()).toUtc(),
        httpStatus: refusal.httpStatus,
        serverCode: refusal.serverCode,
        route: refusal.route,
        requestId: requestId != null && _token.hasMatch(requestId) ? requestId : null,
      );

  static final RegExp _token = RegExp(r'^[A-Za-z0-9:_.+-]{1,64}$');
  static final RegExp _kebab = RegExp(r'^[a-z][a-z0-9-]{1,63}$');

  final String supportCode;
  final String category;
  final DateTime occurredAt;
  final int? httpStatus;
  final String? serverCode;
  final String? route;
  final String? requestId;

  /// The "Copy details" text.
  String get copyText => [
        'codigo_suporte: $supportCode',
        'categoria: $category',
        if (httpStatus != null) 'http: $httpStatus',
        if (serverCode != null) 'codigo_servidor: $serverCode',
        if (route != null) 'rota: $route',
        if (requestId != null) 'id_pedido: $requestId',
        'hora_utc: ${occurredAt.toIso8601String()}',
      ].join('\n');

  /// Body of `client-refusal` (contract client-refusals-v1): the app adds what only it knows.
  Map<String, Object?> toClientRefusalReport({
    required String appVersion,
    required String platform,
    String? sdkVersion,
    String? os,
    String? model,
  }) =>
      {
        'schema': 1,
        'supportCode': supportCode,
        'category': category,
        'occurredAt': occurredAt.toIso8601String(),
        'appVersion': appVersion,
        'platform': platform,
        'sdkVersion': ?sdkVersion,
        'os': ?os,
        'model': ?model,
        'httpStatus': ?httpStatus,
        if (serverCode != null && _kebab.hasMatch(serverCode!)) 'serverCode': serverCode,
        'requestId': ?requestId,
        'offline': false,
      };
}
