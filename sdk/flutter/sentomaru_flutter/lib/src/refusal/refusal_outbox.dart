import 'dart:async';
import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

/// #638: the `client-refusal` report, kept when it cannot be sent. One record: the first problem stays, a later one is
/// dropped. A record older than [maxAge] is discarded. Nothing here throws to the caller.
class SentomaruRefusalOutbox {
  SentomaruRefusalOutbox({
    required this.send,
    this.maxAge = const Duration(hours: 24),
    this.backoff = const [
      Duration(seconds: 30),
      Duration(minutes: 1),
      Duration(minutes: 2),
      Duration(minutes: 5),
      Duration(minutes: 10),
      Duration(minutes: 15),
    ],
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  /// True = done with this report (accepted, or the server will never accept it); false = try again later.
  final Future<bool> Function(Map<String, Object?> report) send;
  final Duration maxAge;
  final List<Duration> backoff;
  final DateTime Function() _now;

  static const String storageKey = 'sentomaru_refusal_pending';

  Timer? _timer;
  int _attempt = 0;
  bool _sending = false;

  Future<void> reportOrKeep(Map<String, Object?> report) async {
    try {
      if (await _safeSend(report)) return;
      if (await pending() == null) {
        await (await SharedPreferences.getInstance()).setString(storageKey, jsonEncode({...report, 'offline': true}));
      }
      _schedule();
    } catch (_) {}
  }

  /// Call once at app start.
  Future<void> resume() async {
    try {
      if (await pending() != null) {
        _attempt = 0;
        _schedule();
      }
    } catch (_) {}
  }

  /// Sends the kept record now, if there is one.
  Future<void> flush() async {
    if (_sending) return;
    _sending = true;
    try {
      final record = await pending();
      if (record == null) return;
      if (await _safeSend(record)) {
        await (await SharedPreferences.getInstance()).remove(storageKey);
        _attempt = 0;
        return;
      }
      _attempt++;
      _schedule();
    } catch (_) {
    } finally {
      _sending = false;
    }
  }

  Future<Map<String, Object?>?> pending() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(storageKey);
    if (raw == null) return null;
    try {
      final map = (jsonDecode(raw) as Map).cast<String, Object?>();
      final at = DateTime.tryParse('${map['occurredAt']}');
      if (at != null && _now().toUtc().difference(at.toUtc()) <= maxAge) return map;
    } catch (_) {}
    await prefs.remove(storageKey);
    return null;
  }

  void dispose() => _timer?.cancel();

  Future<bool> _safeSend(Map<String, Object?> report) async {
    try {
      return await send(report);
    } catch (_) {
      return false;
    }
  }

  void _schedule() {
    if (_timer?.isActive ?? false) return;
    _timer = Timer(backoff[_attempt < backoff.length ? _attempt : backoff.length - 1], () => unawaited(flush()));
  }
}
