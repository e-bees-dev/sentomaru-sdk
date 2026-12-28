import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/widgets.dart';

/// F-04e: what [SentomaruBehaviorMonitor.snapshot] gives the app: the aggregates of the Fraud request member
/// `behaviorSignals`. Computed on the device; no touch, time stamp or coordinate is in it.
class SentomaruBehaviorAggregate {
  const SentomaruBehaviorAggregate({
    required this.sampleCount,
    required this.windowSeconds,
    required this.interTapMeanMs,
    required this.interTapStdDevMs,
    required this.touchPressureVariance,
  });

  final int sampleCount;
  final int windowSeconds;
  final double interTapMeanMs;
  final double interTapStdDevMs;

  /// null when the device reports no touch pressure: the member is then left out of [toJson], never sent as zero (a
  /// constant zero would read as synthetic pressure on the server).
  final double? touchPressureVariance;

  /// The `behaviorSignals` object for the app's backend; `touchPressureVariance` is omitted when null.
  String toJson() {
    final b = StringBuffer(
      '{"sampleCount":$sampleCount,"windowSeconds":$windowSeconds,"interTapMeanMs":${_num(interTapMeanMs, 1)},'
      '"interTapStdDevMs":${_num(interTapStdDevMs, 1)}',
    );
    if (touchPressureVariance != null) {
      b.write(',"touchPressureVariance":${_num(touchPressureVariance!, 4)}');
    }
    b.write('}');
    return b.toString();
  }

  static String _num(double value, int decimals) {
    final scale = math.pow(10, decimals).toDouble();
    final rounded = (value * scale).roundToDouble() / scale;
    if (rounded == rounded.truncateToDouble()) {
      return rounded.toInt().toString();
    }
    var text = rounded.toStringAsFixed(decimals);
    while (text.endsWith('0')) {
      text = text.substring(0, text.length - 1);
    }
    return text;
  }
}

/// F-04e (D-PR1 released by the owner on 17/11/2026): cadence and pressure aggregates of the touches on the screens the app
/// marks, OFF by default and observe-only. The Dart twin of the Android `BehaviorMonitor` and the Swift
/// `SentomaruBehaviorMonitor`: same constants, same window rules, same shared vector
/// (`behavior-aggregate-vectors-v1.json`). Pure Dart: no channel, no native code, no permission.
///
/// * **Opt-in:** [isEnabled] is false until the app calls [enable]. While off, nothing is kept.
/// * **Marked screens only:** wrap the screens you mark (login, payment) in [SentomaruBehaviorRegion].
/// * **Kept, in memory only:** for each touch-down the time gap to the previous one and its pressure, in two bounded
///   lists of [maxSamples]; no coordinate, no event, no text, no id. Nothing goes to disk, log or network, and the plugin
///   sends nothing: [snapshot] hands the aggregates to the app, which decides whether its backend forwards them.
/// * **Window:** at most [windowMs]; a gap above [gapResetMs] starts a new window (a pause is not cadence).
/// * **Small samples:** fewer than [minSamples] intervals give null, never a statistic (the server ignores < 10 too).
/// * **Pressure:** only when the pointer reports a range (`pressureMax > pressureMin`); otherwise the member is left out.
/// * **Injected input and accessibility automation:** `report()` (sentomaru_behavior_report.dart) reads them from the Android `BehaviorMonitor`, fed by the screens
///   marked with `SentomaruClient.markScreen` (not by [SentomaruBehaviorRegion]). On iOS both are unavailable.
class SentomaruBehaviorMonitor {
  SentomaruBehaviorMonitor({bool enabled = false}) : _enabled = enabled;

  /// Off until the app enables it.
  static final SentomaruBehaviorMonitor shared = SentomaruBehaviorMonitor();

  static const int maxSamples = 64;

  /// The server scores only with 10 or more samples (`MinBehaviorSamples`).
  static const int minSamples = 10;
  static const double windowMs = 300000;
  static const double gapResetMs = 30000;

  bool _enabled;
  final List<double> _gaps = [];
  final List<double?> _pressures = [];
  double _lastDownMs = -1;
  double _windowStartMs = -1;

  bool get isEnabled => _enabled;

  /// Turns the collection on. Called by the app, from its own configuration.
  void enable() => _enabled = true;

  /// Turns it off and forgets everything held.
  void disable() {
    _enabled = false;
    _clear();
  }

  /// A touch-down at [eventTimeMs] (a monotonic clock, in milliseconds); [pressure] is null when the pointer reports none.
  /// Never throws.
  void record({
    required bool isDown,
    required double eventTimeMs,
    double? pressure,
  }) {
    if (!_enabled || !isDown || !eventTimeMs.isFinite) return;
    if (_lastDownMs >= 0 &&
        (eventTimeMs < _lastDownMs || eventTimeMs - _lastDownMs > gapResetMs)) {
      _clear();
    }
    if (_lastDownMs >= 0 && eventTimeMs - _windowStartMs > windowMs) _clear();
    if (_lastDownMs >= 0) {
      _gaps.add(eventTimeMs - _lastDownMs);
      _pressures.add(pressure != null && pressure.isFinite ? pressure : null);
      if (_gaps.length > maxSamples) {
        _gaps.removeAt(0);
        _pressures.removeAt(0);
      }
    } else {
      _windowStartMs = eventTimeMs;
    }
    _lastDownMs = eventTimeMs;
  }

  /// The aggregates of the window that ends now, then forgets it; null while disabled or under [minSamples] intervals.
  SentomaruBehaviorAggregate? snapshot() {
    if (!_enabled || _gaps.length < minSamples) return null;
    final n = _gaps.length;
    final g = List<double>.of(_gaps);
    final p = _pressures.every((e) => e != null)
        ? _pressures.whereType<double>().toList()
        : null;
    final window = _lastDownMs - _windowStartMs;
    _clear();
    final mean = g.reduce((a, b) => a + b) / n;
    return SentomaruBehaviorAggregate(
      sampleCount: n,
      windowSeconds: (window / 1000).ceil().clamp(1, 300),
      interTapMeanMs: mean,
      interTapStdDevMs: math.sqrt(_variance(g, mean)),
      touchPressureVariance: p == null
          ? null
          : _variance(p, p.reduce((a, b) => a + b) / n),
    );
  }

  void _clear() {
    _gaps.clear();
    _pressures.clear();
    _lastDownMs = -1;
    _windowStartMs = -1;
  }

  static double _variance(List<double> v, double mean) =>
      v.fold<double>(0, (s, e) => s + (e - mean) * (e - mean)) / v.length;
}

/// Marks a screen for [SentomaruBehaviorMonitor]: it listens to the pointer-downs of its subtree (touch and stylus only,
/// never a mouse) and hands the time and the pressure, nothing else, to [monitor] (the shared one by default). It never
/// takes part in hit testing, so it changes no gesture. While the monitor is off it does nothing.
class SentomaruBehaviorRegion extends StatelessWidget {
  const SentomaruBehaviorRegion({super.key, required this.child, this.monitor});

  final Widget child;

  /// null = [SentomaruBehaviorMonitor.shared].
  final SentomaruBehaviorMonitor? monitor;

  @override
  Widget build(BuildContext context) => Listener(
    behavior: HitTestBehavior.translucent,
    onPointerDown: (event) =>
        onPointerDown(monitor ?? SentomaruBehaviorMonitor.shared, event),
    child: child,
  );

  /// The whole of what the region reads from an event; public so a test can drive it without a widget tree.
  static void onPointerDown(
    SentomaruBehaviorMonitor monitor,
    PointerDownEvent event,
  ) {
    if (!monitor.isEnabled) return;
    if (event.kind != PointerDeviceKind.touch &&
        event.kind != PointerDeviceKind.stylus &&
        event.kind != PointerDeviceKind.invertedStylus) {
      return;
    }
    final hasPressure = event.pressureMax > event.pressureMin;
    monitor.record(
      isDown: true,
      eventTimeMs: event.timeStamp.inMicroseconds / 1000.0,
      pressure: hasPressure ? event.pressure : null,
    );
  }
}
