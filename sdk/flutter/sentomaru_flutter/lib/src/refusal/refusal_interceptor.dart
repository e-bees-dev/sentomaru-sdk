import 'dart:async';

import 'package:dio/dio.dart';

import 'refusal.dart';
import 'refusal_diagnosis.dart';

/// #638: what the UI shows while the gate is being dealt with.
enum SentomaruGateState { ready, binding, reattesting, collectingSignals, suspended, revoked, geoBlocked, unavailable }

/// The app's side of each recovery of the contract. A missing one means that recovery is not attempted.
class SentomaruRecovery {
  const SentomaruRecovery({this.reattest, this.freshSignals, this.resign, this.rebind, this.sessionId});

  /// True when the reattestation completed.
  final Future<bool> Function()? reattest;

  /// A new `x-sentomaru-signals` value, or null.
  final Future<String?> Function()? freshSignals;

  /// A new transaction signature (new nonce) for this request, or null (the person cancelled).
  final Future<String?> Function(RequestOptions request)? resign;

  /// Runs the app's enrollment/bind ladder. The refused operation is never repeated after it.
  final Future<void> Function()? rebind;

  /// The grant's session id, so a request of an account that signed out meanwhile is never sent again.
  final Future<String?> Function()? sessionId;
}

/// Add it to the Dio **after** [SentomaruDioInterceptor]. Repeats a request only where the contract says so, once:
/// after a reattestation, with fresh signals, or with a new transaction signature. It never navigates.
class SentomaruRefusalInterceptor extends Interceptor {
  SentomaruRefusalInterceptor({required Dio dio, this.recovery = const SentomaruRecovery(), this.onRefusal, DateTime Function()? now})
      : _dio = dio,
        _now = now ?? DateTime.now;

  final Dio _dio;
  final SentomaruRecovery recovery;

  /// Every refusal that goes back to the caller (after any recovery).
  final void Function(SentomaruRefusal refusal, RefusalDiagnosis diagnosis)? onRefusal;
  final DateTime Function() _now;

  static const String retriedKey = 'sentomaru_refusal_retried';

  /// Set `true` in `Options.extra` on an operation that needs a presence signature (with its `sentomaru_operation_id`).
  static const String requiresPresenceKey = 'sentomaru_requires_presence';
  static const int outageCount = 3;
  static const Duration outageWindow = Duration(minutes: 2);

  final _states = StreamController<SentomaruGateState>.broadcast();
  SentomaruGateState _state = SentomaruGateState.ready;
  final List<DateTime> _outages = [];

  Stream<SentomaruGateState> get states => _states.stream;
  SentomaruGateState get state => _state;

  void dispose() => _states.close();

  void _emit(SentomaruGateState next) {
    if (_state == next || _states.isClosed) return;
    _state = next;
    _states.add(next);
  }

  @override
  void onResponse(Response response, ResponseInterceptorHandler handler) async {
    if ((response.statusCode ?? 0) < 400) {
      _outages.clear();
      _emit(SentomaruGateState.ready);
      return handler.next(response);
    }
    // The caller accepts error statuses (validateStatus): same rules, answered as a response.
    try {
      handler.next(await _handle(response) ?? response);
    } on DioException catch (e) {
      handler.reject(e);
    }
  }

  @override
  void onError(DioException err, ErrorInterceptorHandler handler) async {
    final response = err.response;
    if (response == null) return handler.next(err);
    try {
      final resent = await _handle(response);
      return resent == null ? handler.next(err) : handler.resolve(resent);
    } on DioException catch (e) {
      return handler.next(e);
    }
  }

  /// The answer of the one resend, or null when the original goes back.
  Future<Response?> _handle(Response response) async {
    final request = response.requestOptions;
    final refusal = SentomaruRefusal.fromResponse(response.statusCode ?? 0, response.data,
        route: request.uri.path,
        retryAfterHeader: response.headers.value('retry-after'),
        presenceExpected: request.extra[requiresPresenceKey] == true &&
            request.extra['sentomaru_tx_signature'] == null &&
            !request.headers.keys.any((name) => name.toLowerCase() == 'x-sentomaru-tx-signature'));
    if (refusal == null) return null;
    final alreadyRetried = request.extra[retriedKey] == true;
    if (!alreadyRetried) {
      final resent = await _recover(refusal, request);
      if (resent != null) return resent;
    }
    // The pass of a resend reports its own refusal; the outer pass must not report it again.
    if (request.extra['sentomaru_refusal_reported'] == true) return null;
    request.extra['sentomaru_refusal_reported'] = true;
    _track(refusal);
    onRefusal?.call(refusal, RefusalDiagnosis.of(refusal, requestId: response.headers.value('x-request-id'), now: _now()));
    return null;
  }

  Future<Response?> _recover(SentomaruRefusal refusal, RequestOptions request) async {
    final before = await _session();
    String? signals, signature;
    try {
      switch (refusal.retry) {
        case SentomaruRetry.reattestOnce:
          if (recovery.reattest == null) return null;
          _emit(SentomaruGateState.reattesting);
          if (!await recovery.reattest!()) return _giveUp();
        case SentomaruRetry.freshSignalsOnce:
          if (recovery.freshSignals == null) return null;
          _emit(SentomaruGateState.collectingSignals);
          signals = await recovery.freshSignals!();
          if (signals == null) return _giveUp();
        case SentomaruRetry.resignOnce:
          signature = await recovery.resign?.call(request);
          if (signature == null) return null;
        case SentomaruRetry.rebind:
          if (recovery.rebind != null) {
            _emit(SentomaruGateState.binding);
            // The banner leaves with the rebind, whatever its outcome; a failed one keeps a revocation visible.
            unawaited(Future.sync(recovery.rebind!).then<void>((_) => _emit(SentomaruGateState.ready), onError: (Object _) {
              _emit(refusal.type == SentomaruRefusalType.revoked ? SentomaruGateState.revoked : SentomaruGateState.ready);
            }));
          }
          return null;
        case SentomaruRetry.renewOnce: // SentomaruDioInterceptor renews and resends by itself.
        case SentomaruRetry.afterWait:
        case SentomaruRetry.user:
        case SentomaruRetry.none:
          return null;
      }
    } catch (_) {
      return _giveUp();
    }
    if (before != await _session()) return _giveUp();

    final headers = Map<String, dynamic>.from(request.headers);
    final drop = {'signature', 'signature-input', 'content-digest', if (signals != null) 'x-sentomaru-signals', if (signature != null) 'x-sentomaru-tx-signature'};
    headers.removeWhere((name, _) => drop.contains(name.toLowerCase()));
    final extra = Map<String, dynamic>.from(request.extra)..[retriedKey] = true;
    if (signals != null) extra['sentomaru_signals'] = signals;
    if (signature != null) extra['sentomaru_tx_signature'] = signature;
    _emit(SentomaruGateState.ready);
    return _dio.fetch<dynamic>(request.copyWith(headers: headers, extra: extra));
  }

  Response? _giveUp() {
    _emit(SentomaruGateState.ready);
    return null;
  }

  Future<String?> _session() async {
    try {
      return await recovery.sessionId?.call();
    } catch (_) {
      return null;
    }
  }

  void _track(SentomaruRefusal refusal) {
    switch (refusal.type) {
      case SentomaruRefusalType.suspended:
        _emit(SentomaruGateState.suspended);
      case SentomaruRefusalType.revoked:
        // With a rebind, its outcome decides the state.
        if (recovery.rebind == null) _emit(SentomaruGateState.revoked);
      case SentomaruRefusalType.geoBlocked:
        _emit(SentomaruGateState.geoBlocked);
      case SentomaruRefusalType.integrityUnavailable:
        final now = _now();
        _outages
          ..removeWhere((at) => now.difference(at) > outageWindow)
          ..add(now);
        if (_outages.length >= outageCount) _emit(SentomaruGateState.unavailable);
      default:
        break;
    }
  }
}
