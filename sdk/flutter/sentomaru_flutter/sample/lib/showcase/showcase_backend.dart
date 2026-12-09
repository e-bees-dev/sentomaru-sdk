// Showcase backend: the REAL Sentomaru SDK (enrollment + one protected call at checkout). The store itself is fake; the
// integrity decision is the server's. Defaults point at the local lab host (adb reverse tcp:8443); override with
// --dart-define=SHOWCASE_BASE=... SHOWCASE_ORG/APP/ENV=... SHOWCASE_LAB_AUTH_AGE=<seconds, empty to omit>
// SHOWCASE_SIGNER_DIGEST=<sha256 of the expected signer> SHOWCASE_TRUST_LAB_CERT=true (debug lab only: trusts the certificate of the configured host).
import 'package:flutter/foundation.dart' show debugPrint;
import 'package:flutter/services.dart';
import 'dart:convert';
import 'dart:math';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

import 'showcase_enrollment.dart';
import 'showcase_geo_guard.dart';
import 'showcase_settings.dart';

enum CheckoutVerdict { approved, challenge, failed }

/// Purchases from this total up (R$ 500,00) are "alto valor": another operation (`concluir_pedido_alto_valor`), which the policy
/// can protect with a human-presence signature (biometrics) without touching the ordinary purchase.
const highValueCents = 50000;
const _highValueOperation = 'concluir_pedido_alto_valor';

bool isHighValue(int totalCents) => totalCents >= highValueCents;

/// How the purchase relates to the human-presence signature (biometrics) of a high-value order.
enum PresenceMode {
  /// A high-value purchase always asks the person (enrolls the key if needed): the app's own rule, as a bank app does.
  auto,

  /// Signs only when the key is already enrolled here; otherwise sends unsigned and lets the server decide (challenge or allow).
  onDemand,

  /// The person agreed to confirm (after a challenge, or a retry after a cancel): enrolls the key if needed and always signs.
  force,
}

class CheckoutOutcome {
  final CheckoutVerdict verdict;
  final String? orderNumber;
  final int? httpStatus;
  final String code;
  final String? hardware;
  final String? attestation;

  /// Lugar que o app declarou com o checkout (rótulo); 'nenhum' quando não declarou.
  final String place;

  /// Linhas extras do caso da loja (reenvio, recibo...), mostradas no painel.
  final List<String> notes;

  /// The tamper signals sent with the checkout: capability id -> state (closed names), in collection order.
  final Map<String, String> sentSignals;

  /// The scope this build is bound to (organization, app, environment), shown on the result.
  final ({String organization, String app, String environment})? scope;

  /// The purchase was of high value (its own operation) and whether it went with the biometric signature; `attempts` counts the sends.
  final bool highValue;
  final bool presenceSigned;
  final int attempts;

  const CheckoutOutcome({
    required this.verdict,
    this.orderNumber,
    this.httpStatus,
    this.code = '-',
    this.hardware,
    this.attestation,
    this.place = 'nenhum',
    this.notes = const [],
    this.sentSignals = const {},
    this.scope,
    this.highValue = false,
    this.presenceSigned = false,
    this.attempts = 1,
  });
}

/// Result of one lab event: the HTTP status the server answered (null when the SDK refused before sending) and a closed code.
class EventOutcome {
  final String id;
  final int? status;
  final String code;
  final String detail;
  final ({String organization, String app, String environment})? scope;
  const EventOutcome({
    required this.id,
    required this.status,
    required this.code,
    this.detail = '',
    this.scope,
  });
}

/// Result of a biometric-key step (enroll or status): a closed code the screen can interpret.
class BiometricOutcome {
  final bool ok;
  final String code;
  final String detail;
  const BiometricOutcome({
    required this.ok,
    required this.code,
    this.detail = '',
  });
}

abstract class ShowcaseBackend {
  /// Enrolls this installation (hardware attestation). Returns a closed summary; throws on failure.
  Future<EnrollmentSummary> enroll();

  /// Places the order through the protected route `/pedidos/{id}/concluir`.
  Future<CheckoutOutcome> placeOrder({
    required String orderId,
    required int totalCents,
    Set<String> signals = const {},
    DeclaredPlace? place,
    bool biometric = false,
    StoreCase storeCase = StoreCase.normal,
    int? loginAgeSeconds,
    PresenceMode presence = PresenceMode.auto,
    void Function(String message)? onProgress,
  });

  /// Enrolls the transaction key (biometric): challenge, key attested by the device, `POST transaction-keys` through the backend.
  Future<BiometricOutcome> enrollBiometric();

  /// Whether the server holds a transaction key for this installation (`POST transaction-keys/status`).
  Future<BiometricOutcome> biometricStatus();

  /// Lab only: asks the lab server to run another published policy (`POST /lab/politica`); returns the closed code of the answer.
  Future<String> setServerPolicy(String name);

  /// Fires one lab event (E01 no proof, E09 tampered body, E10 replay, E12 host outside the list) on the protected route.
  Future<EventOutcome> runEvent(String id);

  Future<void> dispose();
}

class EnrollmentSummary {
  final String hardware;
  final String attestation;
  const EnrollmentSummary(this.hardware, this.attestation);
}

final _closed = RegExp(r'^[a-zA-Z][a-zA-Z0-9_:-]{0,60}$');
String closedCode(Object? value) =>
    value is String && _closed.hasMatch(value) ? value : '-';

class SentomaruShowcaseBackend implements ShowcaseBackend {
  static const _baseUrl = String.fromEnvironment(
    'SHOWCASE_BASE',
    defaultValue: 'https://127.0.0.1:8443',
  );
  static const _org = String.fromEnvironment(
    'SHOWCASE_ORG',
    defaultValue: 'ebees',
  );
  static const _app = String.fromEnvironment(
    'SHOWCASE_APP',
    defaultValue: 'rasp-lab',
  );
  static const _env = String.fromEnvironment(
    'SHOWCASE_ENV',
    defaultValue: 'hml',
  );
  static const _authAge = String.fromEnvironment(
    'SHOWCASE_LAB_AUTH_AGE',
    defaultValue: '30',
  );
  static const _signerDigest = String.fromEnvironment('SHOWCASE_SIGNER_DIGEST');

  /// Session binding with the IdP (E-06): after enrolling, the app asks the host to bind the login session to the grant.
  static const _bind = bool.fromEnvironment('SHOWCASE_BIND', defaultValue: false);
  static const _trustLabCert = bool.fromEnvironment(
    'SHOWCASE_TRUST_LAB_CERT',
    defaultValue: false,
  );

  final SentomaruClient _client = SentomaruClient();
  late final Uri _uri = Uri.parse(_baseUrl);
  late final String _scope = '/integrity/v1/$_org/$_app/$_env';
  EnrollmentSummary? _summary;
  bool _initialized = false;

  /// Lab IdP session id of this login (one per app start / reset): the `sid` the host hashes for the session binding.
  late final String _sessionId = _newSessionId();
  static String _newSessionId() {
    final r = Random.secure();
    return List.generate(24, (_) => r.nextInt(16).toRadixString(16)).join();
  }

  Map<String, String> get _headers => {
    if (_authAge.isNotEmpty) 'X-Lab-Auth-Age-Seconds': _authAge,
    if (_bind) 'X-Lab-Session-Id': _sessionId,
  };

  Dio _dio() {
    final dio = Dio(
      BaseOptions(
        validateStatus: (_) => true,
        connectTimeout: const Duration(seconds: 20),
      ),
    );
    if (_trustLabCert) {
      dio.httpClientAdapter = IOHttpClientAdapter(
        createHttpClient: () =>
            HttpClient()
              ..badCertificateCallback = (cert, host, port) =>
                  host == _uri.host && port == _uri.port,
      );
    }
    return dio;
  }

  @override
  Future<EnrollmentSummary> enroll() async {
    if (_summary != null) return _summary!;
    if (!_initialized) {
      await _client.initialize(
        SentomaruConfig(
          organization: _org,
          app: _app,
          environment: _env,
          enrollmentUrl: '$_baseUrl$_scope/installations',
          renewalUrl: '$_baseUrl$_scope/sessions',
          reattestation: SentomaruReattestationConfig(
            challengeUrl: '$_baseUrl$_scope/reattestations/challenges',
            submitUrl: '$_baseUrl$_scope/reattestations',
            minInterval: const Duration(seconds: 60),
          ),
          declaredEnforce: true,
          declaredInstallationResponse: true,
          allowedHosts: {_uri.host},
        ),
      );
      _initialized = true;
    }
    final grant = await resumeOrEnroll(
      state: _client.state,
      load: _loadEnrollment,
      sessionId: _client.sessionId,
      reset: _client.reset,
      enroll: () async => _client.enroll(await _fetchChallenge()),
      save: _saveEnrollment,
    );
    if (_bind) await _bindSession(grant.installationId, grant.sessionId);
    return _summary = EnrollmentSummary(
      closedCode(grant.hardwareStatus),
      closedCode(grant.attestationStatus),
    );
  }

  static const _native = MethodChannel('br.com.ebees.sentomaru.lab/native');

  // Only the lab Android host keeps these (installation id and two status codes); elsewhere a restart enrolls again.
  Future<Map<String, String>?> _loadEnrollment() async {
    try {
      return await _native.invokeMapMethod<String, String>('loadEnrollment');
    } on MissingPluginException {
      return null;
    }
  }

  Future<void> _saveEnrollment(Map<String, String> values) async {
    try {
      await _native.invokeMethod<void>('saveEnrollment', values);
    } on MissingPluginException {
      // Nothing to keep it in: the next process resets and enrolls.
    }
  }

  /// `POST /api/v1/integridade/bind-session` (host): binds this login session to the grant just issued. A refusal stops the purchase.
  Future<void> _bindSession(String installationId, String grantSessionId) async {
    final r = await _dio().post<dynamic>(
      '$_baseUrl/api/v1/integridade/bind-session',
      data: Uint8List.fromList(
        utf8.encode(
          jsonEncode({'installationId': installationId, 'grantSessionId': grantSessionId}),
        ),
      ),
      options: Options(contentType: 'application/json', headers: _headers),
    );
    if (r.statusCode != 201 && r.statusCode != 409) {
      throw StateError('bind-session refused (${r.statusCode})');
    }
  }

  /// A fresh enrollment challenge from the host (`POST /integrity/challenges`), as the app gets it before enrolling.
  Future<EnrollmentChallenge> _fetchChallenge() async {
    final issued = await _dio().post<Map<String, dynamic>>(
      '$_baseUrl/integrity/challenges',
      data: Uint8List.fromList(utf8.encode('{}')),
      options: Options(contentType: 'application/json', headers: _headers),
    );
    if (issued.statusCode != 201 || issued.data == null) {
      throw StateError('challenge refused (${issued.statusCode})');
    }
    final body = issued.data!;
    return EnrollmentChallenge(
      id: (body['challengeId'] ?? body['id']) as String,
      token: (body['challenge'] ?? body['token']) as String,
      expiresAt: DateTime.parse(body['expiresAt'] as String),
      attestationChallenge: base64Decode(body['attestationChallenge'] as String),
    );
  }

  @override
  Future<CheckoutOutcome> placeOrder({
    required String orderId,
    required int totalCents,
    Set<String> signals = const {},
    DeclaredPlace? place,
    bool biometric = false,
    StoreCase storeCase = StoreCase.normal,
    int? loginAgeSeconds,
    PresenceMode presence = PresenceMode.auto,
    void Function(String message)? onProgress,
  }) async {
    final summary = await enroll();
    if (storeCase != StoreCase.normal && storeCase != StoreCase.highValueNoBio) {
      return _storeCaseOrder(
        storeCase,
        summary,
        orderId,
        totalCents,
        loginAgeSeconds,
        signals,
      );
    }
    final declared = place != null && place.declares ? place : null;
    final dio = _dio()
      ..addSentomaru(
        _client,
        location: declared == null
            ? null
            : declared.fromDevice
            ? SentomaruLocationSharing(_deviceFix)
            : SentomaruLocationSharing(
                () async => SentomaruLocationFix(
                  latitude: declared.latitude!,
                  longitude: declared.longitude!,
                  accuracyMeters: 25,
                ),
              ),
        routes: SentomaruRoutes(
          hosts: [_uri.host],
          routes: [
            SentomaruRoute('/pedidos/*/concluir', 'concluir_pedido'),
            SentomaruRoute('/pedidos/*/concluir-alto-valor', _highValueOperation),
          ],
        ),
      );
    final highValue = isHighValue(totalCents);
    final bytes = Uint8List.fromList(
      utf8.encode(jsonEncode({'totalCents': totalCents})),
    );
    // The signature covers the exact bytes Dio sends, so a signed purchase sends the pre-encoded bytes as they are.
    final enrolledHere =
        highValue && await const SentomaruTransactionSigner().isEnrolled();
    final wantsSignature =
        storeCase != StoreCase.highValueNoBio &&
        (biometric ||
            presence == PresenceMode.force ||
            (highValue && (presence == PresenceMode.auto || enrolledHere)));
    CheckoutOutcome failed(
      String code, {
      int? status,
      List<String> notes = const [],
      int attempts = 1,
    }) => CheckoutOutcome(
      verdict: CheckoutVerdict.failed,
      httpStatus: status,
      code: code,
      hardware: summary.hardware,
      attestation: summary.attestation,
      place: declared?.label ?? 'nenhum',
      notes: notes,
      scope: (organization: _org, app: _app, environment: _env),
      highValue: highValue,
      attempts: attempts,
    );
    const maxAttempts = 3;
    var attempts = 0;
    var presenceSigned = false;
    late SignalsSnapshot snapshot;
    late Response<dynamic> response;
    while (true) {
      attempts++;
      snapshot = await _collect(signals);
      final extra = <String, Object>{'sentomaru_signals': snapshot.toJson()};
      presenceSigned = false;
      if (wantsSignature) {
        if (attempts > 1) {
          onProgress?.call('Confirme a biometria de novo para reenviar a compra');
        }
        try {
          extra.addAll(await _presenceSignature(orderId, bytes));
          presenceSigned = true;
        } on SentomaruTransactionException catch (e) {
          return failed(_txCode(e.error), attempts: attempts);
        } on SentomaruTransactionKeyException catch (e) {
          // 429 / 5xx of the key routes: the server may say when to come back (Retry-After).
          return failed(
            closedCode(e.code),
            status: e.statusCode,
            attempts: attempts,
            notes: [
              if (e.retryAfter != null)
                'Tente de novo em ${e.retryAfter!.inSeconds} s',
            ],
          );
        }
      }
      try {
        response = await dio.post<dynamic>(
          '$_baseUrl/pedidos/$orderId/${highValue ? 'concluir-alto-valor' : 'concluir'}',
          data: wantsSignature ? bytes : <String, dynamic>{'totalCents': totalCents},
          options: Options(
            contentType: 'application/json',
            headers: loginAgeSeconds == null
                ? _headers
                : {..._headers, 'X-Lab-Auth-Age-Seconds': '$loginAgeSeconds'},
            extra: extra,
          ),
        );
      } on DioException catch (e) {
        if (!_isNetworkFailure(e) || attempts >= maxAttempts) {
          return failed(
            'network',
            attempts: attempts,
            notes: ['Sem resposta do servidor após $attempts tentativa(s)'],
          );
        }
        final wait = Duration(seconds: attempts);
        onProgress?.call(
          'Sem conexão. Tentando de novo em ${wait.inSeconds} s (${attempts + 1}/$maxAttempts)',
        );
        await Future<void>.delayed(wait);
        continue;
      }
      final transient = const {429, 502, 503, 504}.contains(response.statusCode);
      if (transient && attempts < maxAttempts) {
        final wait = _retryAfter(response) ?? Duration(seconds: attempts * 2);
        onProgress?.call(
          'Servidor ocupado (${response.statusCode}). Tentando de novo em ${wait.inSeconds} s (${attempts + 1}/$maxAttempts)',
        );
        await Future<void>.delayed(wait);
        continue;
      }
      break;
    }
    final status = response.statusCode ?? 0;
    final data = response.data;
    final code = data is Map ? closedCode(data['code']) : '-';
    if (status == 401 && (code == 'installation-unknown' || code == 'session-unknown')) {
      // The server dropped this installation: forget it locally, the next purchase enrolls the device again.
      await _client.reset();
      _summary = null;
    }
    final verdict = status >= 200 && status < 300
        ? CheckoutVerdict.approved
        : (status == 401 && code == 'challenge-required'
              ? CheckoutVerdict.challenge
              : CheckoutVerdict.failed);
    return CheckoutOutcome(
      verdict: verdict,
      orderNumber: verdict == CheckoutVerdict.approved
          ? orderId.toUpperCase()
          : null,
      httpStatus: status,
      code: code,
      hardware: summary.hardware,
      attestation: summary.attestation,
      place: declared?.label ?? 'nenhum',
      scope: (organization: _org, app: _app, environment: _env),
      notes: [
        if (attempts > 1) 'Tentativas: $attempts',
        if (presenceSigned) 'Confirmada com biometria',
      ],
      sentSignals: {
        for (final o in snapshot.observations)
          o.capabilityId: closedCode(o.state.wireName),
      },
      highValue: highValue,
      presenceSigned: presenceSigned,
      attempts: attempts,
    );
  }

  /// `cancelled` and friends keep their names; the ones that could be mistaken for a server problem get a `tx-` prefix.
  static String _txCode(SentomaruTransactionError e) => switch (e) {
    SentomaruTransactionError.unavailable ||
    SentomaruTransactionError.signingFailed ||
    SentomaruTransactionError.unsupported => 'tx-${closedCode(e.name)}',
    _ => closedCode(e.name),
  };

  /// A request that never got an answer (offline, timeout, reset): safe to send again.
  static bool _isNetworkFailure(DioException e) => const {
    DioExceptionType.connectionError,
    DioExceptionType.connectionTimeout,
    DioExceptionType.sendTimeout,
    DioExceptionType.receiveTimeout,
  }.contains(e.type);

  /// `Retry-After` in seconds (1 to 10 for the lab), or null.
  static Duration? _retryAfter(Response<dynamic> r) {
    final seconds = int.tryParse(r.headers.value('retry-after') ?? '');
    return seconds == null ? null : Duration(seconds: seconds.clamp(1, 10));
  }

  Future<Response<dynamic>> _post(
    String url,
    List<int> body,
    Map<String, String> signed,
  ) => _dio().post<dynamic>(
    url,
    data: Uint8List.fromList(body),
    options: Options(
      contentType: 'application/json',
      headers: {..._headers, ...signed},
    ),
  );

  @override
  Future<EventOutcome> runEvent(String id) async {
    await enroll();
    final scope = (organization: _org, app: _app, environment: _env);
    final url = '$_baseUrl/pedidos/lab-${id.toLowerCase()}/concluir';
    final body = utf8.encode('{"totalCents":1000}');
    EventOutcome outcome(Response<dynamic> r, [String detail = '']) {
      final data = r.data;
      return EventOutcome(
        id: id,
        status: r.statusCode,
        code: data is Map ? closedCode(data['code']) : '-',
        detail: detail,
        scope: scope,
      );
    }

    Future<SignedMessageHeaders> sign(String target, List<int> payload) =>
        _client.sign(
          method: 'POST',
          targetUri: target,
          operation: 'concluir_pedido',
          bodyBytes: Uint8List.fromList(payload),
        );

    EventOutcome local(String code, [String detail = '']) =>
        EventOutcome(id: id, status: null, code: code, detail: detail, scope: scope);

    switch (id) {
      case 'E02':
        // Observe route: telemetry only, answered even without a proof.
        final r = await _dio().get<dynamic>(
          '$_baseUrl/pedidos/lab-e02',
          options: Options(headers: _headers),
        );
        return outcome(r);
      case 'E11':
        var accepted = 0;
        var refused = 0;
        for (var i = 0; i < 20; i++) {
          final burstBody = utf8.encode('{"totalCents":${1000 + i}}');
          final signed = await sign(url, burstBody);
          final r = await _post(url, burstBody, signed.headers);
          (r.statusCode == 200 ? accepted++ : refused++);
        }
        return EventOutcome(
          id: id,
          status: refused == 0 ? 200 : 429,
          code: refused == 0 ? '-' : 'rate-limited',
          detail: '20 requisições assinadas: $accepted aceitas, $refused recusadas',
          scope: scope,
        );
      case 'E13':
        await _client.rotate(await _fetchChallenge());
        return local('rotated', 'Chave rotacionada; a instalação continua a mesma');
      case 'E14':
        for (var i = 0; i < 3; i++) {
          await _client.reset();
          _summary = null;
          await enroll();
        }
        return local('reenrolled', '3 instalações novas (reset + novo cadastro)');
      case 'E15':
        final outcome15 = await _client.reattest();
        return local(switch (outcome15) {
          ReattestationCompleted() => 'completed',
          ReattestationNotNow() => 'notNow',
          ReattestationUnsupported() => 'unsupported',
          ReattestationRefused() => 'refused',
        });
      case 'E01':
        return outcome(await _post(url, body, const {}));
      case 'E09':
        final signed = await sign(url, body);
        final tampered = utf8.encode('{"totalCents":999999}');
        return outcome(await _post(url, tampered, signed.headers));
      case 'E10':
        final signed = await sign(url, body);
        final first = await _post(url, body, signed.headers);
        final second = await _post(url, body, signed.headers);
        return outcome(second, '1ª requisição: ${first.statusCode}');
      case 'E12':
        try {
          await sign('https://example.com/lab', body);
          return EventOutcome(
            id: id,
            status: null,
            code: 'signed-unexpectedly',
            scope: scope,
          );
        } on SentomaruException catch (e) {
          return EventOutcome(
            id: id,
            status: null,
            code: closedCode(e.code.name),
            scope: scope,
          );
        }
    }
    throw ArgumentError('unknown event $id');
  }

  /// Casos reais da loja que mudam o que o checkout manda (valor trocado, reenvio, retry de cobrança, chamada sem o SDK).
  Future<CheckoutOutcome> _storeCaseOrder(
    StoreCase storeCase,
    EnrollmentSummary summary,
    String orderId,
    int totalCents,
    int? loginAgeSeconds,
    Set<String> signals,
  ) async {
    final headers = loginAgeSeconds == null
        ? _headers
        : {..._headers, 'X-Lab-Auth-Age-Seconds': '$loginAgeSeconds'};
    final url = '$_baseUrl/pedidos/$orderId/concluir';
    List<int> bodyOf(int total) =>
        utf8.encode(jsonEncode({'totalCents': total}));
    Future<Response<dynamic>> post(
      String target,
      List<int> body,
      Map<String, String> signed,
    ) => _dio().post<dynamic>(
      target,
      data: Uint8List.fromList(body),
      options: Options(
        contentType: 'application/json',
        headers: {...headers, ...signed},
      ),
    );
    // The signals snapshot travels signed with every purchase of these cases, as in the ordinary purchase: a sensitive operation
    // without it is challenged by the built-in rule (SIGNALS_MISSING). A fresh snapshot per signature (freshness window).
    Future<Map<String, String>> signalsHeader() async => {
      'x-sentomaru-signals': encodeSignalsHeader(
        (await _collect(signals)).toJson(),
      ),
    };
    Future<SignedMessageHeaders> sign(
      String target,
      List<int> body,
      String operation,
    ) async => _client.sign(
      method: 'POST',
      targetUri: target,
      operation: operation,
      bodyBytes: Uint8List.fromList(body),
      optionalHeaders: await signalsHeader(),
    );
    String codeOf(Response<dynamic> r) =>
        r.data is Map ? closedCode((r.data as Map)['code']) : '-';
    CheckoutOutcome outcomeOf(Response<dynamic> r, List<String> notes) {
      final status = r.statusCode ?? 0;
      final code = codeOf(r);
      final verdict = status >= 200 && status < 300
          ? CheckoutVerdict.approved
          : (status == 401 && code == 'challenge-required'
                ? CheckoutVerdict.challenge
                : CheckoutVerdict.failed);
      return CheckoutOutcome(
        verdict: verdict,
        orderNumber: verdict == CheckoutVerdict.approved
            ? orderId.toUpperCase()
            : null,
        httpStatus: status,
        code: code,
        hardware: summary.hardware,
        attestation: summary.attestation,
        notes: ['Caso do lab: ${storeCase.label}', ...notes],
        scope: (organization: _org, app: _app, environment: _env),
      );
    }

    switch (storeCase) {
      case StoreCase.tamper:
        final signed = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final altered = await post(
          url,
          bodyOf((totalCents / 10).round()),
          signed.headers,
        );
        return outcomeOf(altered, [
          'Valor assinado: $totalCents centavos; valor enviado: ${(totalCents / 10).round()}',
        ]);
      case StoreCase.doubleTap:
        final signed = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final first = await post(url, bodyOf(totalCents), signed.headers);
        final second = await post(url, bodyOf(totalCents), signed.headers);
        return outcomeOf(first, [
          'Reenvio: ${second.statusCode} ${codeOf(second)}',
        ]);
      case StoreCase.noSdk:
        return outcomeOf(await post(url, bodyOf(totalCents), const {}), [
          'Requisição enviada sem assinatura do SDK',
        ]);
      case StoreCase.payRetry:
        final payUrl = '$_baseUrl/pedidos/$orderId/pagar';
        final body = bodyOf(totalCents);
        // Contrato J-01f: 16–64 caracteres [A-Za-z0-9-]; o id do pedido sozinho é curto demais.
        final operationId = 'pagamento-$orderId';
        Future<Response<dynamic>> pay() async {
          final signed = await _client.sign(
            method: 'POST',
            targetUri: payUrl,
            operation: 'pagar_pedido',
            bodyBytes: Uint8List.fromList(body),
            optionalHeaders: {...await signalsHeader(), 'x-sentomaru-operation-id': operationId},
          );
          return post(payUrl, body, signed.headers);
        }
        final first = await pay();
        final second = await pay();
        String? receipt(Response<dynamic> r) =>
            r.data is Map ? closedCode((r.data as Map)['receipt']) : null;
        final same =
            receipt(first) != null && receipt(first) == receipt(second);
        return outcomeOf(first, [
          'Reenvio: ${second.statusCode}',
          'Recibo igual no reenvio: ${same ? 'sim' : 'não'}',
        ]);
      case StoreCase.reattest:
        // First try: the policy asks for a recent reattestation. The app reattests, then retries once.
        final firstSigned = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final first = await post(url, bodyOf(totalCents), firstSigned.headers);
        if (first.statusCode == 401 && codeOf(first) == 'challenge-required') {
          final done = await _client.reattest();
          final label = switch (done) {
            ReattestationCompleted() => 'completed',
            ReattestationNotNow() => 'notNow',
            ReattestationUnsupported() => 'unsupported',
            ReattestationRefused() => 'refused',
          };
          final retrySigned = await sign(url, bodyOf(totalCents), 'concluir_pedido');
          final retry = await post(url, bodyOf(totalCents), retrySigned.headers);
          return outcomeOf(retry, [
            'Primeira tentativa: ${first.statusCode} ${codeOf(first)}',
            'Reatestação: $label',
          ]);
        }
        return outcomeOf(first, ['Reatestação: não pedida']);
      case StoreCase.rotateBuy:
        await _client.rotate(await _fetchChallenge());
        final rotated = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final afterRotate = await post(url, bodyOf(totalCents), rotated.headers);
        return outcomeOf(afterRotate, ['Chave rotacionada antes da compra']);
      case StoreCase.reinstallBuy:
        for (var i = 0; i < 3; i++) {
          await _client.reset();
          _summary = null;
          await enroll();
        }
        final fresh = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final afterReinstall = await post(url, bodyOf(totalCents), fresh.headers);
        return outcomeOf(afterReinstall, ['Instalações novas antes da compra: 3']);
      case StoreCase.flashSale:
        var ok = 0;
        var refused = 0;
        Response<dynamic>? last;
        for (var i = 0; i < 20; i++) {
          final oid = '$orderId-$i';
          final target = '$_baseUrl/pedidos/$oid/concluir';
          final body = bodyOf(totalCents + i);
          final signed = await sign(target, body, 'concluir_pedido');
          last = await post(target, body, signed.headers);
          (last.statusCode == 200 ? ok++ : refused++);
        }
        return outcomeOf(last!, ['Pedidos aceitos: $ok', 'Pedidos recusados: $refused']);
      case StoreCase.trackOrder:
        final buySigned = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final bought = await post(url, bodyOf(totalCents), buySigned.headers);
        final lookup = await _dio().get<dynamic>(
          '$_baseUrl/pedidos/$orderId',
          options: Options(headers: headers),
        );
        return outcomeOf(bought, ['Acompanhar pedido: ${lookup.statusCode} ${codeOf(lookup)}']);
      case StoreCase.hijackedSession:
        // The purchase is signed by this installation, but the login session on it is another person's: the host hashes the other
        // session id, so the hash no longer matches the one bound to this grant.
        final stolen = await sign(url, bodyOf(totalCents), 'concluir_pedido');
        final hijacked = await _dio().post<dynamic>(
          url,
          data: Uint8List.fromList(bodyOf(totalCents)),
          options: Options(
            contentType: 'application/json',
            headers: {...headers, ...stolen.headers, 'X-Lab-Session-Id': _newSessionId()},
          ),
        );
        return outcomeOf(hijacked, ['Sessão de login trocada por a de outra pessoa depois do vínculo']);
      case StoreCase.normal:
      case StoreCase.highValueNoBio:
        throw StateError('${storeCase.name} runs in the ordinary purchase path');
    }
  }

  Dio _keysDio() {
    final dio = _dio()..options.baseUrl = _baseUrl;
    return dio..addSentomaru(_client);
  }

  /// The key class this installation enrolled: strong biometrics only, or biometrics-or-device-credential when the device has no strong
  /// biometric (the A05m has only a weak face unlock). The same class must be used to sign.
  bool _presenceStrong = true;

  /// Enrolls the transaction key (attestation chain). Tries strong biometrics first and falls back to biometric-or-credential when
  /// the device cannot make that key (`unavailable`: no strong biometric enrolled).
  Future<void> _enrollPresenceKey(SentomaruTransactionKeys keys) async {
    try {
      await keys.enroll(biometricOnly: true);
      _presenceStrong = true;
    } on SentomaruTransactionException catch (e) {
      if (e.error != SentomaruTransactionError.unavailable &&
          e.error != SentomaruTransactionError.noUserAuthentication) {
        rethrow;
      }
      await keys.enroll(biometricOnly: false);
      _presenceStrong = false;
    } on SentomaruTransactionKeyException catch (e) {
      if (e.code != 'auth-not-hardware-enforced' && e.code != 'tx-key-auth-not-hardware-enforced') rethrow;
      await keys.enroll(biometricOnly: false);
      _presenceStrong = false;
    }
  }

  /// The biometric signature of one purchase (D-25): enrolls the transaction key once, shows the BiometricPrompt, and enrolls again
  /// once if a new fingerprint invalidated the key. The operation id is the same for every retry of this purchase (16-64 characters),
  /// the signature is new each time.
  Future<Map<String, Object>> _presenceSignature(String orderId, Uint8List bytes) async {
    final keys = SentomaruTransactionKeys(dio: _keysDio());
    Future<Map<String, Object>> sign() => keys.signedExtra(
      operationId: 'compra-$orderId',
      body: bytes,
      reason: 'Confirmar a compra',
      biometricOnly: _presenceStrong,
    );
    if (!(await keys.status()).enrolled) await _enrollPresenceKey(keys);
    try {
      return await sign();
    } on SentomaruTransactionException catch (e) {
      if (e.error != SentomaruTransactionError.keyInvalidated) rethrow;
      await _enrollPresenceKey(keys);
      return sign();
    }
  }

  @override
  Future<BiometricOutcome> enrollBiometric() async {
    await enroll();
    try {
      final keys = SentomaruTransactionKeys(dio: _keysDio());
      await _enrollPresenceKey(keys);
      final enrollment = await keys.status();
      return BiometricOutcome(
        ok: true,
        code: 'enrolled',
        detail: closedCode(enrollment.userAuthentication),
      );
    } on SentomaruTransactionKeyException catch (e) {
      return BiometricOutcome(
        ok: false,
        code: closedCode(e.code),
        detail: closedCode(e.reason),
      );
    } on SentomaruTransactionException catch (e) {
      return BiometricOutcome(ok: false, code: closedCode(e.error.name));
    }
  }

  @override
  Future<String> setServerPolicy(String name) async {
    final r = await _dio().post<dynamic>(
      '$_baseUrl/lab/politica',
      data: Uint8List.fromList(utf8.encode(jsonEncode({'politica': name}))),
      options: Options(contentType: 'application/json'),
    );
    if (r.statusCode == 200) return 'ok';
    return r.data is Map ? closedCode((r.data as Map)['code']) : 'sem-resposta';
  }

  @override
  Future<BiometricOutcome> biometricStatus() async {
    await enroll();
    try {
      final status = await SentomaruTransactionKeys(dio: _keysDio()).status();
      return BiometricOutcome(
        ok: status.enrolled,
        code: status.enrolled ? 'enrolled' : 'not-enrolled',
        detail: closedCode(status.userAuthentication),
      );
    } on SentomaruTransactionKeyException catch (e) {
      return BiometricOutcome(ok: false, code: closedCode(e.code));
    }
  }

  /// Collects only what the switches ask for and drops the observations of the switched-off signals (they are not sent).
  Future<SignalsSnapshot> _collect(Set<String> signals) async {
    final wantsRasp = raspSignals.any((s) => signals.contains(s.id));
    final wantsIntegrity = appIntegritySignals.any(
      (s) => signals.contains(s.id),
    );
    final raw = await _client.collectSignalsSnapshot(
      rasp: wantsRasp,
      appIntegrity: wantsIntegrity && _signerDigest.isNotEmpty
          ? AppIntegritySignals(expectedSignerDigests: [_signerDigest])
          : null,
    );
    final known = allTamperSignals.map((s) => s.id).toSet();
    return SignalsSnapshot(
      collectedAt: raw.collectedAt,
      durationMs: raw.durationMs,
      observations: [
        for (final o in raw.observations)
          if (!known.contains(o.capabilityId) ||
              signals.contains(o.capabilityId))
            o,
      ],
    );
  }

  @override
  Future<void> dispose() => _client.reset().catchError((_) {});
}

const _labNative = MethodChannel('br.com.ebees.sentomaru.lab/native');

/// Posição lida pelo SDK Android (permissão conferida a cada chamada, nada guardado); `null` = sem cabeçalho.
Future<SentomaruLocationFix?> _deviceFix() async {
  final fix = await _labNative.invokeMapMethod<String, double>('location');
  final synthetic = fix != null && isSyntheticLabPoint(fix['latitude'], fix['longitude']);
  debugPrint('lab-geo source=${fix == null ? 'none' : synthetic ? 'synthetic' : 'dropped'}');
  if (fix == null || !synthetic) {
    return null;
  }
  return SentomaruLocationFix(
    latitude: fix['latitude']!,
    longitude: fix['longitude']!,
    accuracyMeters: fix['accuracyMeters'],
  );
}
