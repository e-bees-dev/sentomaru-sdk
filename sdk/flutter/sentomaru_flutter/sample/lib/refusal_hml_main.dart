// #638 device proof: the SDK's refusal interceptor and screens against the lab host, which talks to the HML gate.
// Synthetic data only. Logs closed fields (case, status, code, type, retry), never headers, bodies or ids.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:sentomaru_flutter/sentomaru_refusal_widgets.dart';

import 'showcase/showcase_enrollment.dart';

const _base = 'https://127.0.0.1:8443';
const _scope = '$_base/integrity/v1/ebees/ecommerce/hml';
const _native = MethodChannel('br.com.ebees.sentomaru.lab/native');

void main() => runApp(const MaterialApp(home: _Proof()));

String _random(int length) {
  final r = Random.secure();
  return List.generate(length, (_) => r.nextInt(16).toRadixString(16)).join();
}

class _Case {
  const _Case(this.id, this.label, {this.path = 'concluir', this.cents = 1000, this.sdk = true, this.extra = const {}, this.bound = true});
  final String id, label, path;
  final int cents;
  final bool sdk, bound;
  final Map<String, Object> extra;
}

class _Proof extends StatefulWidget {
  const _Proof();
  @override
  State<_Proof> createState() => _ProofState();
}

class _ProofState extends State<_Proof> {
  final _client = SentomaruClient();
  final _sessionId = _random(24);
  String _status = 'preparando';
  int _requests = 0;
  (SentomaruRefusal, RefusalDiagnosis)? _last;
  SentomaruRefusalInterceptor? _refusals;
  late final Dio _dio;

  static final _cases = <_Case>[
    const _Case('reattest', 'A. compra com build não registrado'),
    const _Case('highvalue', 'B. alto valor sem assinatura', path: 'concluir-alto-valor', cents: 89900),
    const _Case('nosdk', 'C. requisição sem prova', sdk: false),
    _Case('txbogus', 'D. assinatura de transação falsa', path: 'concluir-alto-valor', cents: 89900, extra: {
      'sentomaru_tx_signature': 'sentomaru-tx-v2.${'A' * 22}.${DateTime.now().millisecondsSinceEpoch ~/ 1000}.${'A' * 86}',
    }),
    const _Case('nobind', 'E. sessão de login sem vínculo', bound: false),
    const _Case('geotamper', 'F. posição alterada no caminho'),
    const _Case('revoked', 'G. instalação revogada'),
    const _Case('swapped', 'H. sessão de login trocada depois do vínculo'),
  ];

  Dio _newDio() {
    final dio = Dio(BaseOptions(connectTimeout: const Duration(seconds: 20)));
    dio.httpClientAdapter = IOHttpClientAdapter(
      createHttpClient: () => HttpClient()..badCertificateCallback = (_, host, port) => host == '127.0.0.1' && port == 8443,
    );
    return dio;
  }

  @override
  void initState() {
    super.initState();
    _prepare();
  }

  Future<void> _prepare() async {
    try {
      await _client.initialize(SentomaruConfig(
        organization: 'ebees',
        app: 'ecommerce',
        environment: 'hml',
        enrollmentUrl: '$_scope/installations',
        renewalUrl: '$_scope/sessions',
        reattestation: const SentomaruReattestationConfig(
          challengeUrl: '$_scope/reattestations/challenges',
          submitUrl: '$_scope/reattestations',
          minInterval: Duration(seconds: 60),
        ),
        declaredEnforce: true,
        declaredInstallationResponse: true,
        allowedHosts: {'127.0.0.1'},
      ));
      final grant = await resumeOrEnroll(
        state: _client.state,
        load: () => _native.invokeMapMethod<String, String>('loadEnrollment'),
        sessionId: _client.sessionId,
        reset: _client.reset,
        enroll: () async => _client.enroll(await _challenge()),
        save: (v) => _native.invokeMethod<void>('saveEnrollment', v),
      );
      final bind = await _newDio().post<dynamic>('$_base/api/v1/integridade/bind-session',
          data: utf8.encode(jsonEncode({'installationId': grant.installationId, 'grantSessionId': grant.sessionId})),
          options: Options(contentType: 'application/json', headers: {'X-Lab-Session-Id': _sessionId}, validateStatus: (_) => true));
      // The installation id is not secret; the operator needs it to revoke at the end (case G).
      debugPrint('lab-refusal ready bind=${bind.statusCode} installation=${grant.installationId}');
      _buildDio();
      setState(() => _status = 'pronto');
    } catch (e) {
      debugPrint('lab-refusal prepare-failed type=${e.runtimeType}');
      setState(() => _status = 'falha ao preparar');
    }
  }

  Future<EnrollmentChallenge> _challenge() async {
    final r = await _newDio().post<Map<String, dynamic>>('$_base/integrity/challenges',
        data: utf8.encode('{}'), options: Options(contentType: 'application/json', headers: {'X-Lab-Session-Id': _sessionId}));
    final body = r.data!;
    return EnrollmentChallenge(
      id: (body['challengeId'] ?? body['id']) as String,
      token: (body['challenge'] ?? body['token']) as String,
      expiresAt: DateTime.parse(body['expiresAt'] as String),
      attestationChallenge: base64Decode(body['attestationChallenge'] as String),
    );
  }

  void _buildDio() {
    _dio = _newDio()
      ..addSentomaru(
        _client,
        location: SentomaruLocationSharing(() async => const SentomaruLocationFix(latitude: -23.55, longitude: -46.63, accuracyMeters: 25)),
        routes: SentomaruRoutes(hosts: ['127.0.0.1'], routes: [
          SentomaruRoute('/pedidos/*/concluir', 'concluir_pedido'),
          SentomaruRoute('/pedidos/*/concluir-alto-valor', 'concluir_pedido_alto_valor'),
        ]),
      );
    _dio.interceptors.add(InterceptorsWrapper(onRequest: (o, h) {
      _requests++;
      h.next(o);
    }));
    _refusals = SentomaruRefusalInterceptor(
      dio: _dio,
      onRefusal: (refusal, diagnosis) => _last = (refusal, diagnosis),
      recovery: SentomaruRecovery(
        reattest: () async {
          final outcome = await _client.reattest();
          debugPrint('lab-refusal reattest outcome=${outcome.runtimeType}');
          return outcome is ReattestationCompleted;
        },
        rebind: () async => debugPrint('lab-refusal rebind called'),
        sessionId: _client.sessionId,
      ),
    );
    _dio.interceptors.add(_refusals!);
  }

  Future<void> _run(_Case c) async {
    _last = null;
    _requests = 0;
    setState(() => _status = '${c.id}: enviando');
    final body = Uint8List.fromList(utf8.encode(jsonEncode({'totalCents': c.cents})));
    final url = '$_base/pedidos/lab-${c.id}-${_random(6)}/${c.path}';
    final dio = c.sdk ? _dio : (_newDio()..interceptors.add(_refusals!));
    int? status;
    try {
      final r = await dio.post<dynamic>(url,
          data: body,
          options: Options(contentType: 'application/json', headers: {
            'X-Lab-Auth-Age-Seconds': '30',
            // H keeps the first 8 characters, so the lab host sees the same user with another login session.
            if (c.bound) 'X-Lab-Session-Id': c.id == 'swapped' ? '${_sessionId.substring(0, 8)}${_random(16)}' : _sessionId,
          }, extra: {
            ...c.extra,
            if (c.sdk) 'sentomaru_signals': (await _client.collectSignalsSnapshot(rasp: false)).toJson(),
          }));
      status = r.statusCode;
    } on DioException catch (e) {
      status = e.response?.statusCode;
      if (e.response == null) debugPrint('lab-refusal case=${c.id} local=${e.error.runtimeType}');
    }
    final last = _last;
    // Cases without the SDK interceptors do not count requests.
    debugPrint('lab-refusal case=${c.id} status=$status code=${last?.$1.serverCode} type=${last?.$1.type.name} '
        'kind=${last?.$1.challengeKind} retry=${last?.$1.retry.name} requests=${c.sdk ? _requests : 1} state=${_refusals!.state.name}');
    if (!mounted) return;
    setState(() => _status = '${c.id}: $status ${last?.$1.serverCode ?? '-'}');
    if (last != null) await _show(last.$1, last.$2);
  }

  Future<void> _show(SentomaruRefusal refusal, RefusalDiagnosis diagnosis) async {
    switch (refusal.type) {
      case SentomaruRefusalType.suspended:
        await _push((close) => SentomaruSuspendedScreen(
            diagnosis: diagnosis, suspendedUntil: refusal.suspendedUntil, onRetry: () async => close(), onSignOut: close));
      case SentomaruRefusalType.revoked:
      case SentomaruRefusalType.tenantNotAllowed:
        await _push((close) => SentomaruBlockedScreen(type: refusal.type, diagnosis: diagnosis, onSignOut: close));
      case SentomaruRefusalType.stepUpRequired:
        await showSentomaruConfirmation(context, summary: 'Pagar R\$ 899,00 a Loja Aurora (sintético)');
      default:
        await showSentomaruRefusalDialog(context, refusal: refusal, diagnosis: diagnosis);
    }
  }

  Future<void> _push(Widget Function(VoidCallback close) screen) => Navigator.of(context)
      .push(MaterialPageRoute<void>(builder: (route) => screen(() => Navigator.of(route).pop())));

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Prova #638 (HML)')),
        body: Column(children: [
          Text(_status),
          if (_refusals != null)
            StreamBuilder<SentomaruGateState>(
              stream: _refusals!.states,
              initialData: _refusals!.state,
              builder: (_, state) => SentomaruStatusBanner(state: state.data!),
            ),
          Expanded(
            child: ListView(children: [
              for (final c in _cases)
                ListTile(title: Text(c.label), onTap: _refusals == null ? null : () => _run(c)),
            ]),
          ),
        ]),
      );
}
