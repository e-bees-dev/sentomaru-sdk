import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';

/// F-04e: off by default, aggregates only, nothing kept outside memory, no statistic from a small sample, and the same
/// aggregates as the Android and Swift monitors on the shared vector `contracts/sdk/behavior-aggregate-vectors-v1.json`.
void main() {
  void fed(
    SentomaruBehaviorMonitor m,
    int taps, {
    double gap = 250,
    double? pressure = 0.4,
    double start = 1000,
  }) {
    for (var i = 0; i <= taps; i++) {
      m.record(isDown: true, eventTimeMs: start + i * gap, pressure: pressure);
    }
  }

  test('off by default keeps and gives nothing', () {
    final m = SentomaruBehaviorMonitor();
    expect(m.isEnabled, isFalse);
    fed(m, 30);
    expect(m.snapshot(), isNull);
    m.enable();
    expect(m.snapshot(), isNull, reason: 'nothing from the time it was off');
    expect(SentomaruBehaviorMonitor.shared.isEnabled, isFalse);
  });

  test('robotic cadence gives zero deviation and zero pressure variance', () {
    final m = SentomaruBehaviorMonitor()..enable();
    fed(m, 12);
    final a = m.snapshot()!;
    expect(a.sampleCount, 12);
    expect(a.interTapMeanMs, closeTo(250, 1e-9));
    expect(a.interTapStdDevMs, closeTo(0, 1e-9));
    expect(a.touchPressureVariance, closeTo(0, 1e-9));
    expect(a.windowSeconds, 3);
  });

  test('under ten intervals is null and the tenth gives an aggregate', () {
    final m = SentomaruBehaviorMonitor()..enable();
    fed(m, SentomaruBehaviorMonitor.minSamples - 1);
    expect(m.snapshot(), isNull);
    m.record(isDown: true, eventTimeMs: 1000 + 10 * 250, pressure: 0.4);
    expect(m.snapshot(), isNotNull);
  });

  test('snapshot forgets the window and disable forgets everything', () {
    final m = SentomaruBehaviorMonitor()..enable();
    fed(m, 12);
    expect(m.snapshot(), isNotNull);
    expect(m.snapshot(), isNull);
    fed(m, 12);
    m
      ..disable()
      ..enable();
    expect(m.snapshot(), isNull);
  });

  test(
    'only downs count, time going backwards resets, a broken clock costs one touch',
    () {
      final m = SentomaruBehaviorMonitor()..enable();
      for (var i = 0; i <= 12; i++) {
        m.record(isDown: true, eventTimeMs: 1000 + i * 250, pressure: 0.4);
        m.record(isDown: false, eventTimeMs: 1100 + i * 250, pressure: 0.4);
      }
      expect(m.snapshot()!.sampleCount, 12);
      fed(m, 6);
      m.record(isDown: true, eventTimeMs: 5, pressure: 0.4);
      expect(m.snapshot(), isNull);
      m.record(isDown: true, eventTimeMs: double.nan, pressure: 0.4);
    },
  );

  test('no pressure means no pressure member, never zero', () {
    final m = SentomaruBehaviorMonitor()..enable();
    fed(m, 12, pressure: null);
    final a = m.snapshot()!;
    expect(a.touchPressureVariance, isNull);
    expect(a.toJson().contains('touchPressureVariance'), isFalse);
    fed(m, 12, pressure: double.nan);
    expect(
      m.snapshot()!.touchPressureVariance,
      isNull,
      reason: 'a non-finite pressure is not a pressure',
    );
  });

  test('json has only aggregates, no time, no raw value', () {
    final m = SentomaruBehaviorMonitor()..enable();
    fed(m, 12, start: 987654321);
    final json = m.snapshot()!.toJson();
    expect(
      json,
      '{"sampleCount":12,"windowSeconds":3,"interTapMeanMs":250,"interTapStdDevMs":0,"touchPressureVariance":0}',
    );
    expect(json.contains('987654321'), isFalse);
    expect(json.toLowerCase().contains('injected'), isFalse);
    const one = SentomaruBehaviorAggregate(
      sampleCount: 11,
      windowSeconds: 4,
      interTapMeanMs: 347.2727,
      interTapStdDevMs: 140.9765,
      touchPressureVariance: 0.009314,
    );
    expect(
      one.toJson(),
      '{"sampleCount":11,"windowSeconds":4,"interTapMeanMs":347.3,"interTapStdDevMs":141,"touchPressureVariance":0.0093}',
    );
  });

  test('the shared vectors give the same aggregates', () {
    final file = File(
      '../../../contracts/sdk/behavior-aggregate-vectors-v1.json',
    );
    if (!file.existsSync()) {
      markTestSkipped('behavior vectors are not part of this tree');
      return;
    }
    final v = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    final c = v['constants'] as Map<String, dynamic>;
    expect(c['minSamples'], SentomaruBehaviorMonitor.minSamples);
    expect(c['maxSamples'], SentomaruBehaviorMonitor.maxSamples);
    expect(
      (c['windowMs'] as num).toDouble(),
      SentomaruBehaviorMonitor.windowMs,
    );
    expect(
      (c['gapResetMs'] as num).toDouble(),
      SentomaruBehaviorMonitor.gapResetMs,
    );
    final cases = (v['cases'] as List).cast<Map<String, dynamic>>();
    expect(cases.length, greaterThanOrEqualTo(9));
    for (final k in cases) {
      final name = k['name'] as String;
      final m = SentomaruBehaviorMonitor()..enable();
      for (final t in (k['touches'] as List).cast<Map<String, dynamic>>()) {
        m.record(
          isDown: true,
          eventTimeMs: (t['tMs'] as num).toDouble(),
          pressure: (t['pressure'] as num?)?.toDouble(),
        );
      }
      final got = m.snapshot();
      final want = k['expected'] as Map<String, dynamic>?;
      if (want == null) {
        expect(got, isNull, reason: name);
        continue;
      }
      expect(got, isNotNull, reason: name);
      expect(got!.sampleCount, want['sampleCount'], reason: name);
      expect(got.windowSeconds, want['windowSeconds'], reason: name);
      void close(double a, num w, String what) {
        final d = w.toDouble();
        expect(
          (a - d).abs(),
          lessThanOrEqualTo(d.abs() * 1e-6 > 1e-9 ? d.abs() * 1e-6 : 1e-9),
          reason: '$name $what',
        );
      }

      close(got.interTapMeanMs, want['interTapMeanMs'] as num, 'mean');
      close(got.interTapStdDevMs, want['interTapStdDevMs'] as num, 'stddev');
      final wp = want['touchPressureVariance'] as num?;
      if (wp == null) {
        expect(got.touchPressureVariance, isNull, reason: name);
      } else {
        close(got.touchPressureVariance!, wp, 'pressure');
      }
    }
  });

  PointerDownEvent down(
    int micros, {
    PointerDeviceKind kind = PointerDeviceKind.touch,
    double pressure = 0.5,
    double max = 1,
    double min = 0,
  }) => PointerDownEvent(
    timeStamp: Duration(microseconds: micros),
    kind: kind,
    pressure: pressure,
    pressureMax: max,
    pressureMin: min,
  );

  test(
    'the region hands only time and pressure, touch and stylus only, and nothing while off',
    () {
      final m = SentomaruBehaviorMonitor();
      SentomaruBehaviorRegion.onPointerDown(m, down(1000));
      m.enable();
      for (var i = 0; i <= 12; i++) {
        SentomaruBehaviorRegion.onPointerDown(
          m,
          down(1000000 + i * 250000, pressure: 0.3 + (i % 4) * 0.1),
        );
        SentomaruBehaviorRegion.onPointerDown(
          m,
          down(1000000 + i * 250000 + 1, kind: PointerDeviceKind.mouse),
        );
      }
      final a = m.snapshot()!;
      expect(a.sampleCount, 12, reason: 'the mouse downs do not count');
      expect(a.touchPressureVariance, greaterThan(0));
      for (var i = 0; i <= 12; i++) {
        SentomaruBehaviorRegion.onPointerDown(
          m,
          down(1000000 + i * 250000, pressure: 1, max: 1, min: 1),
        );
      }
      expect(
        m.snapshot()!.touchPressureVariance,
        isNull,
        reason: 'a pointer with no pressure range reports none',
      );
    },
  );

  testWidgets(
    'the region listens to the pointer downs of its subtree and takes no part in hit testing',
    (tester) async {
      final m = SentomaruBehaviorMonitor()..enable();
      var tapped = 0;
      await tester.pumpWidget(
        Directionality(
          textDirection: TextDirection.ltr,
          child: SentomaruBehaviorRegion(
            monitor: m,
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: () => tapped++,
              child: const SizedBox(width: 100, height: 100),
            ),
          ),
        ),
      );
      for (var i = 0; i < 12; i++) {
        await tester.tapAt(const Offset(50, 50));
        await tester.pump(const Duration(milliseconds: 250));
      }
      expect(tapped, 12, reason: 'the region does not swallow the gesture');
      expect(m.snapshot()?.sampleCount, 11);
    },
  );

  test('the source has no disk, log, network or channel', () {
    final file = File('lib/src/sentomaru_behavior.dart');
    final src = file.readAsStringSync();
    for (final forbidden in [
      'dart:io',
      'dart:convert',
      'MethodChannel',
      'package:dio',
      'print(',
      'debugPrint',
      'SharedPreferences',
    ]) {
      expect(src.contains(forbidden), isFalse, reason: forbidden);
    }
    expect(src.contains('injectedInputDetected'), isFalse);
    expect(src.contains('accessibilityAutomationActive'), isFalse);
  });

  group('report with the native marks', () {
    test('the report source sends nothing over the channel and keeps nothing', () {
      final source = File('lib/src/sentomaru_behavior_report.dart').readAsStringSync();
      expect(source, contains("invokeMapMethod<String, Object?>('behaviorMarks');")); // no argument
      for (final banned in ['dart:io', 'print(', 'log(', 'HttpClient', 'SharedPreferences']) {
        expect(source.contains(banned), isFalse, reason: banned);
      }
    });

    const channel = MethodChannel('sentomaru_flutter');
    void answer(Object? Function()? reply) {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, reply == null ? null : (call) async => reply());
    }

    setUp(TestWidgetsFlutterBinding.ensureInitialized);
    tearDown(() {
      answer(null);
      debugDefaultTargetPlatformOverride = null;
    });

    test('null while disabled', () async {
      expect(await SentomaruBehaviorMonitor().report(), isNull);
    });

    test('Android: a seen mark is sent as true, a mark not seen is left out', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      answer(() => {'injectedInputDetected': true, 'accessibilityAutomationActive': false});
      final r = (await SentomaruBehaviorMonitor(enabled: true).report())!;
      expect(r.injectedInput, SentomaruBehaviorMark.seen);
      expect(r.accessibilityAutomation, SentomaruBehaviorMark.notSeen);
      expect(r.toJson(), '{"injectedInputDetected":true}');
    });

    test('an absent key, a failure and iOS are unavailable, never not seen', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      for (final reply in <Object? Function()>[
        () => <String, Object>{},
        () => throw PlatformException(code: 'x'),
      ]) {
        answer(reply);
        final r = (await SentomaruBehaviorMonitor(enabled: true).report())!;
        expect(r.injectedInput, SentomaruBehaviorMark.unavailable);
        expect(r.accessibilityAutomation, SentomaruBehaviorMark.unavailable);
        expect(r.toJson(), isNull);
      }
      answer(null); // no plugin on the channel
      expect((await SentomaruBehaviorMonitor(enabled: true).report())!.injectedInput, SentomaruBehaviorMark.unavailable);
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      answer(() => {'injectedInputDetected': true});
      expect((await SentomaruBehaviorMonitor(enabled: true).report())!.injectedInput, SentomaruBehaviorMark.unavailable);
    });
  });
}
