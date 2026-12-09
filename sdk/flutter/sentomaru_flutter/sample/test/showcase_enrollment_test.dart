import 'package:flutter_test/flutter_test.dart';
import 'package:sentomaru_flutter/sentomaru_flutter.dart';
import 'package:sentomaru_flutter_sample/showcase/showcase_enrollment.dart';

const _saved = {'installationId': 'inst-1', 'hardwareStatus': 'hardware', 'attestationStatus': 'verified'};

void main() {
  Future<(Map<String, String>, List<String>)> run(
    InstallationState state, {
    Map<String, String>? saved,
    String? sessionId = 'session-now',
  }) async {
    final calls = <String>[];
    final grant = await resumeOrEnroll(
      state: () async => state,
      load: () async => saved,
      sessionId: () async => sessionId,
      reset: () async => calls.add('reset'),
      enroll: () async {
        calls.add('enroll');
        return const EnrollmentGrant(
          installationId: 'inst-new', keyId: 'k', sessionId: 's-new',
          hardwareStatus: 'hardware', attestationStatus: 'verified');
      },
      save: (_) async => calls.add('save'),
    );
    return (
      {'installationId': grant.installationId, 'sessionId': grant.sessionId},
      calls,
    );
  }

  test('after a restart an enrolled installation is reused, not enrolled again', () async {
    final (grant, calls) = await run(InstallationState.enrolled, saved: _saved);
    expect(grant, {'installationId': 'inst-1', 'sessionId': 'session-now'});
    expect(calls, isEmpty);
  });

  test('a first run enrolls and keeps what the next process needs', () async {
    final (grant, calls) = await run(InstallationState.notEnrolled);
    expect(grant['installationId'], 'inst-new');
    expect(calls, ['enroll', 'save']);
  });

  test('a record the app cannot resume is cleared before enrolling', () async {
    for (final (state, saved, sessionId) in [
      (InstallationState.enrolled, null, 'session-now'),
      (InstallationState.enrolled, _saved, null),
      (InstallationState.enrollmentRequired, _saved, null),
      (InstallationState.keyInvalidated, _saved, null),
    ]) {
      final (_, calls) = await run(state, saved: saved, sessionId: sessionId);
      expect(calls, ['reset', 'enroll', 'save'], reason: '$state saved=${saved != null} session=$sessionId');
    }
  });
}
