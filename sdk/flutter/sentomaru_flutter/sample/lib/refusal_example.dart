// #638: the ready-made refusal screens against an in-process stub of the gate. No network, no enrollment, no secrets.
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:sentomaru_flutter/sentomaru_refusal_widgets.dart';

/// Stands for the app's backend: answers each path with the gate's status and body.
class StubGate implements HttpClientAdapter {
  /// Set by "reattest": the next call of that route passes.
  bool reattested = false;

  static const Map<String, (int, Map<String, Object?>)> routes = {
    '/suspended': (403, {'code': 'installation-suspended', 'suspendedUntil': '2030-01-01T18:30:00Z'}),
    '/blocked': (403, {'code': 'tenant-not-allowed'}),
    '/denied': (403, {'code': 'policy-denied'}),
    '/outage': (503, {'code': 'integrity-unavailable'}),
    '/step-up': (401, {'code': 'challenge-required', 'challengeKind': 'step_up'}),
    '/reattest': (401, {'code': 'challenge-required', 'challengeKind': 'reattest'}),
  };

  @override
  Future<ResponseBody> fetch(RequestOptions options, Stream<Uint8List>? requestStream, Future<void>? cancelFuture) async {
    var (status, body) = routes[options.uri.path] ?? (200, <String, Object?>{});
    if (options.uri.path == '/reattest' && reattested) (status, body) = (200, <String, Object?>{});
    return ResponseBody.fromString(jsonEncode(body), status, headers: {
      'content-type': ['application/json'],
    });
  }

  @override
  void close({bool force = false}) {}
}

class RefusalExampleApp extends StatelessWidget {
  const RefusalExampleApp({super.key, this.reattestTime = const Duration(seconds: 2)});

  final Duration reattestTime;

  @override
  Widget build(BuildContext context) => MaterialApp(home: _Home(reattestTime: reattestTime));
}

class _Home extends StatefulWidget {
  const _Home({required this.reattestTime});

  final Duration reattestTime;

  @override
  State<_Home> createState() => _HomeState();
}

class _HomeState extends State<_Home> {
  final _gate = StubGate();
  late final Dio _dio = Dio(BaseOptions(baseUrl: 'https://stub.invalid'))..httpClientAdapter = _gate;
  late final SentomaruRefusalInterceptor _refusals;
  (SentomaruRefusal, RefusalDiagnosis)? _last;
  String _result = '';

  @override
  void initState() {
    super.initState();
    _refusals = SentomaruRefusalInterceptor(
      dio: _dio,
      onRefusal: (refusal, diagnosis) => _last = (refusal, diagnosis),
      // A real app calls `client.reattest()` here.
      recovery: SentomaruRecovery(reattest: () async {
        await Future<void>.delayed(widget.reattestTime);
        return _gate.reattested = true;
      }),
    );
    _dio.interceptors.add(_refusals);
  }

  @override
  void dispose() {
    _refusals.dispose();
    super.dispose();
  }

  /// What an app does with each refusal: the SDK classifies, the app chooses the screen and navigates.
  Future<void> _call(String path) async {
    _last = null;
    _gate.reattested = false;
    setState(() => _result = '');
    try {
      await _dio.post<dynamic>(path);
      if (mounted) setState(() => _result = 'Operação concluída');
    } on DioException {
      final last = _last;
      if (last == null || !mounted) return;
      final (refusal, diagnosis) = last;
      switch (refusal.type) {
        case SentomaruRefusalType.suspended:
          await _push((close) => SentomaruSuspendedScreen(
              diagnosis: diagnosis, suspendedUntil: refusal.suspendedUntil, onRetry: () async => close(), onSignOut: close));
        case SentomaruRefusalType.tenantNotAllowed:
          await _push((close) => SentomaruBlockedScreen(type: refusal.type, diagnosis: diagnosis, onSignOut: close));
        case SentomaruRefusalType.stepUpRequired:
          final confirmed = await showSentomaruConfirmation(context, summary: 'Pagar R\$ 899,00 a Loja Aurora');
          if (mounted) setState(() => _result = confirmed ? 'Confirmado: o app assina aqui' : 'Cancelado: nada foi enviado');
        default:
          await showSentomaruRefusalDialog(context, refusal: refusal, diagnosis: diagnosis);
      }
    }
  }

  Future<void> _push(Widget Function(VoidCallback close) screen) => Navigator.of(context).push(MaterialPageRoute<void>(
        builder: (route) => screen(() => Navigator.of(route).pop()),
      ));

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Recusas do gate')),
        body: Column(children: [
          StreamBuilder<SentomaruGateState>(
            stream: _refusals.states,
            initialData: SentomaruGateState.ready,
            builder: (_, state) => SentomaruStatusBanner(state: state.data!),
          ),
          Expanded(
            child: ListView(children: [
              for (final (path, label) in const [
                ('/suspended', 'Instalação suspensa'),
                ('/blocked', 'Acesso bloqueado'),
                ('/denied', 'Operação recusada pela política'),
                ('/outage', 'Verificação fora do ar (3 vezes liga a faixa)'),
                ('/step-up', 'Confirmação com biometria'),
                ('/reattest', 'Reatestação'),
                ('/ok', 'Operação aceita'),
              ])
                ListTile(title: Text(label), onTap: () => _call(path)),
              Padding(padding: const EdgeInsets.all(16), child: Text(_result)),
            ]),
          ),
        ]),
      );
}
