import 'package:sentomaru_flutter/sentomaru_flutter.dart';

/// What the app does about its installation when a process starts.
///
/// The SDK keeps the key and the grant across restarts, and `enroll` with a **new** challenge over that record is refused
/// (`enrollmentRequired`). So an enrolled installation is reused, with the few non-secret fields the app saved; a record
/// that cannot be resumed (nothing saved, no session, interrupted enrollment, invalidated key) is reset first, which
/// creates a new installation on the server.
Future<EnrollmentGrant> resumeOrEnroll({
  required Future<InstallationState> Function() state,
  required Future<Map<String, String>?> Function() load,
  required Future<String?> Function() sessionId,
  required Future<void> Function() reset,
  required Future<EnrollmentGrant> Function() enroll,
  required Future<void> Function(Map<String, String>) save,
}) async {
  final current = await state();
  if (current == InstallationState.enrolled) {
    final saved = await load();
    final session = await sessionId();
    final id = saved?['installationId'];
    if (id != null && session != null) {
      return EnrollmentGrant(
        installationId: id,
        keyId: '',
        sessionId: session,
        hardwareStatus: saved!['hardwareStatus'] ?? 'unknown',
        attestationStatus: saved['attestationStatus'] ?? 'notEvaluated',
      );
    }
  }
  if (current != InstallationState.notEnrolled) await reset();
  final grant = await enroll();
  await save({
    'installationId': grant.installationId,
    'hardwareStatus': grant.hardwareStatus,
    'attestationStatus': grant.attestationStatus,
  });
  return grant;
}
