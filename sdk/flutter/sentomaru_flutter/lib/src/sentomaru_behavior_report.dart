import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'sentomaru_behavior.dart';

/// What is known about one mark of [SentomaruBehaviorReport]. [notSeen] is not proof of a clean device; [unavailable] means the
/// platform or the setup gives no answer.
enum SentomaruBehaviorMark { seen, notSeen, unavailable }

/// F-04e: the cadence [aggregate] plus the two marks of the Android `BehaviorMonitor`. Assistive technology produces the same
/// marks as an injecting program: never deny on them alone.
class SentomaruBehaviorReport {
  const SentomaruBehaviorReport({
    required this.aggregate,
    required this.injectedInput,
    required this.accessibilityAutomation,
  });

  final SentomaruBehaviorAggregate? aggregate;
  final SentomaruBehaviorMark injectedInput;
  final SentomaruBehaviorMark accessibilityAutomation;

  /// The `behaviorSignals` object for the app's backend: a mark is sent only as `true` when seen (as the native report), never
  /// as `false`. null when there is nothing to send.
  String? toJson() {
    final parts = <String>[
      if (aggregate != null)
        aggregate!.toJson().substring(1, aggregate!.toJson().length - 1),
      if (injectedInput == SentomaruBehaviorMark.seen) '"injectedInputDetected":true',
      if (accessibilityAutomation == SentomaruBehaviorMark.seen)
        '"accessibilityAutomationActive":true',
    ];
    return parts.isEmpty ? null : '{${parts.join(',')}}';
  }
}

/// F3-6: kept apart from the monitor, whose source has no channel. The call sends nothing: no touch, time or pressure crosses.
extension SentomaruBehaviorNativeReport on SentomaruBehaviorMonitor {
  /// [snapshot] plus the native marks; null while disabled. Asking consumes the window, natively too. Never throws.
  /// On Android it calls the native `report()`, which also ends an operation opened with `beginOperation()` and whose
  /// `humanTouchAbsent` is discarded here.
  Future<SentomaruBehaviorReport?> report() async {
    if (!isEnabled) return null;
    final aggregate = snapshot();
    Map<String, Object?>? marks;
    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
      try {
        marks = await const MethodChannel('sentomaru_flutter').invokeMapMethod<String, Object?>('behaviorMarks');
      } on PlatformException {
        marks = null;
      } on MissingPluginException {
        marks = null;
      }
    }
    SentomaruBehaviorMark mark(String key) => switch (marks?[key]) {
      true => SentomaruBehaviorMark.seen,
      false => SentomaruBehaviorMark.notSeen,
      _ => SentomaruBehaviorMark.unavailable,
    };
    return SentomaruBehaviorReport(
      aggregate: aggregate,
      injectedInput: mark('injectedInputDetected'),
      accessibilityAutomation: mark('accessibilityAutomationActive'),
    );
  }
}
