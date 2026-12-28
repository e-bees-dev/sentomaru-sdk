import 'dart:convert';

import 'exceptions.dart';
import 'models.dart';

/// One capability of the contract catalog `contracts/sdk/signals-catalog-v1.json`: id, version and provenance.
class SignalCapability {
  final String capabilityId;
  final String version;

  /// `client_observed` (collected by the SDK in the app process) or `server_verified` (set by the API only).
  final String source;

  const SignalCapability(this.capabilityId, this.version, this.source);

  bool get isServerVerified => source == 'server_verified';
}

/// D-05e: the plugin's copy of the contract catalog `contracts/sdk/signals-catalog-v1.json`, in the same order.
/// `signals_snapshot_test.dart` compares it with the JSON, so a catalog change fails `flutter test` until this follows.
abstract final class SentomaruSignalsCatalog {
  /// Catalog `version`; sent as the snapshot `catalogVersion`.
  static const version = '1.28.0';

  static const capabilities = <SignalCapability>[
    SignalCapability('debug_attached', '1.0.0', 'client_observed'),
    SignalCapability('emulator_detected', '1.0.0', 'client_observed'),
    SignalCapability('root_indicated', '1.0.0', 'client_observed'),
    SignalCapability('app_signing_digest', '1.0.0', 'client_observed'),
    SignalCapability('installer_source', '1.0.0', 'client_observed'),
    SignalCapability('os_version', '1.0.0', 'client_observed'),
    SignalCapability('play_integrity_failed', '1.0.0', 'server_verified'),
    SignalCapability('build_unregistered', '1.0.0', 'server_verified'),
    SignalCapability('debugger_attached', '1.0.0', 'client_observed'),
    SignalCapability('app_debuggable', '1.0.0', 'client_observed'),
    SignalCapability('dev_settings_enabled', '1.0.0', 'client_observed'),
    SignalCapability('root_artifacts', '1.0.0', 'client_observed'),
    SignalCapability('emulator_indicated', '1.0.0', 'client_observed'),
    SignalCapability('hook_framework_java', '1.0.0', 'client_observed'),
    SignalCapability('app_identity_mismatch', '1.0.0', 'server_verified'),
    SignalCapability('app_access_risk', '1.0.0', 'server_verified'),
    SignalCapability('play_protect_risk', '1.0.0', 'server_verified'),
    SignalCapability('app_signer_mismatch', '1.0.0', 'client_observed'),
    SignalCapability('installer_class', '1.0.0', 'client_observed'),
    SignalCapability('code_integrity', '1.0.0', 'client_observed'),
    SignalCapability('a11y_risk', '1.0.0', 'client_observed'),
    SignalCapability('overlay', '1.0.0', 'client_observed'),
    SignalCapability('ime_untrusted', '1.0.0', 'client_observed'),
    SignalCapability('synthetic_input', '1.1.0', 'client_observed'),
    SignalCapability('known_malware', '1.0.0', 'client_observed'),
    SignalCapability('sms_app_untrusted', '1.0.0', 'client_observed'),
    SignalCapability('screen_capture', '1.1.0', 'client_observed'),
    SignalCapability('screen_shared', '1.0.0', 'client_observed'),
    SignalCapability('location_mock', '1.0.0', 'client_observed'),
    SignalCapability('call_active', '1.0.0', 'client_observed'),
    SignalCapability('native_instrumentation', '1.0.0', 'client_observed'),
    SignalCapability('binary_integrity', '1.0.0', 'client_observed'),
    SignalCapability('jailbreak_artifacts', '1.0.0', 'client_observed'),
    SignalCapability('dyld_injection', '1.0.0', 'client_observed'),
    SignalCapability('native_injection', '1.0.0', 'client_observed'),
    SignalCapability('boot_integrity', '1.0.0', 'client_observed'),
    SignalCapability('app_virtualized', '1.0.0', 'client_observed'),
    SignalCapability('native_hook_indicated', '1.0.0', 'client_observed'),
    SignalCapability('bundle_integrity', '1.0.0', 'client_observed'),
  ];

  /// The six capabilities of `collectSignals()` (catalog 1.0.0), frozen until the J-04 report.
  static const defaultCapabilityIds = <String>[
    'debug_attached', 'emulator_detected', 'root_indicated', 'app_signing_digest', 'installer_source', 'os_version',
  ];

  /// The D-05 capabilities (catalog 1.3.0), collected only with `collectSignalsSnapshot(rasp: true)`.
  static const raspCapabilityIds = <String>[
    'debugger_attached', 'app_debuggable', 'dev_settings_enabled', 'root_artifacts', 'emulator_indicated',
    'hook_framework_java',
  ];

  /// The D-12c capabilities (catalog 1.5.0), collected only with `collectSignalsSnapshot(appIntegrity: …)` (D-12e,
  /// plugin 0.13.0; Android `SignalsCollector.appIntegrityDetectors`).
  static const appIntegrityCapabilityIds = <String>['app_signer_mismatch', 'installer_class', 'code_integrity'];

  /// The D-24 consultive capabilities (catalog 1.8.0; `known_malware` in 1.9.0; `sms_app_untrusted` in 1.27.0, #914):
  /// collected by the Android SDK by opt-in
  /// (`SignalsCollector.deviceThreatDetectors`); the plugin collects them on Android with
  /// `collectSignalsSnapshot(deviceThreat: …)` (plan 44).
  static const deviceThreatCapabilityIds = <String>[
    'a11y_risk', 'overlay', 'ime_untrusted', 'synthetic_input', 'known_malware', 'sms_app_untrusted',
  ];

  /// The D-20 consultive screen capabilities (catalog 1.10.0): collected by the Android SDK by opt-in
  /// (`SignalsCollector.screenDetectors`); the plugin collects them with `collectSignalsSnapshot(screen: true)` (Android
  /// since plan 44; iOS since D-27).
  static const screenCapabilityIds = <String>['screen_capture', 'screen_shared'];

  /// The F-07/F-08 consultive session capabilities (catalog 1.13.0): collected by the Android SDK by opt-in
  /// (`SignalsCollector.sessionDetectors`); the plugin collects them with `collectSignalsSnapshot(session: true)`
  /// (`call_active` only on iOS, catalog 1.22.0).
  static const sessionCapabilityIds = <String>['location_mock', 'call_active'];

  /// The D-19 consultive instrumentation capability (catalog 1.16.0, RASP): collected by the Android SDK by opt-in
  /// (`signals-rasp`); the plugin does not collect it yet.
  static const instrumentationCapabilityIds = <String>['native_instrumentation'];

  /// The Android RASP native injection capability (catalog 1.19.0): collected by the Android SDK by opt-in
  /// (`SignalsCollector.injectionDetectors()`); the plugin does not collect it yet.
  static const injectionCapabilityIds = <String>['native_injection'];
  static const bootCapabilityIds = <String>['boot_integrity'];
  static const virtualCapabilityIds = <String>['app_virtualized'];

  /// The G13 Android RASP consultive, heuristic native-hook capability (catalog 1.23.0): collected by the Android SDK by
  /// opt-in (`SignalsCollector.nativeHookDetectors()`); the plugin does not collect it yet.
  static const nativeHookCapabilityIds = <String>['native_hook_indicated'];

  /// The D-12c iOS consultive capability (catalog 1.17.0): collected by the iOS SDK by opt-in
  /// (`SignalsCollector.snapshot(binaryIntegrity: true)`); the plugin does not collect it yet.
  static const binaryIntegrityCapabilityIds = <String>['binary_integrity'];

  /// The iOS RASP consultive capabilities (catalog 1.18.0): collected by the iOS SDK by opt-in
  /// (`SignalsCollector.snapshot(iosRasp: true)`).
  static const iosRaspCapabilityIds = <String>['jailbreak_artifacts', 'dyld_injection'];

  /// The iOS bundle-integrity consultive capability (catalog 1.24.0, #816): collected by the iOS SDK by opt-in
  /// (`SignalsCollector.snapshot(bundleIntegrity: ...)`).
  static const bundleIntegrityCapabilityIds = <String>['bundle_integrity'];

  /// Ids only the server sets (`server_verified` in the catalog). Sent by the app, the server refuses the whole
  /// snapshot (`server_capability_reserved`), so [SignalsSnapshot.toMap] drops them.
  static Set<String> get serverVerifiedIds =>
      {for (final c in capabilities) if (c.isServerVerified) c.capabilityId};

  static SignalCapability? byId(String capabilityId) {
    final id = capabilityId.toLowerCase();
    for (final c in capabilities) {
      if (c.capabilityId == id) return c;
    }
    return null;
  }
}

/// D-12e (0.13.0): opt-in for the three app integrity capabilities of the catalog 1.5.0 in
/// `SentomaruClient.collectSignalsSnapshot(appIntegrity: …)`: `app_signer_mismatch`, `installer_class`,
/// `code_integrity`. Declared by the app and evadable; the server compares `code_integrity` (D-12c-2) and has the
/// stronger `app_identity_mismatch` for an enrolled app.
///
/// [expectedSignerDigests] is the app's own configuration: the SHA-256 of every signing certificate it accepts (the
/// whole rotation lineage; with Play App Signing, Google's certificate), 64 hex digits with or without `:` (keytool
/// form), any case. Empty = `UNKNOWN` `no_reference`. Anything else is refused before the native call
/// ([SentomaruErrorCode.configurationError]); no digest of the device ever goes in a `detail`.
///
/// iOS (#816 follow-up): [expectedIosBundleId] and [expectedIosTeamId] are the values the app compiles in for the
/// `bundle_integrity` capability (`SentomaruBundleIntegrity.Expected`), read only with `rasp: true` and only on iOS
/// (the digests are Android only). Without them the iOS check runs with no reference: a re-signed app whose bundle is
/// internally coherent passes without an indicator (`team_id_mismatch`/`bundle_id_mismatch` need the expected value).
/// Bundle id: 1 to 155 of `[A-Za-z0-9.-]`; team id: 10 of `[A-Z0-9]`; anything else is refused before the native call
/// ([SentomaruErrorCode.configurationError]). Declared by the app and evadable like the digests.
class AppIntegritySignals {
  final List<String> expectedSignerDigests;
  final String? expectedIosBundleId;
  final String? expectedIosTeamId;

  AppIntegritySignals({required List<String> expectedSignerDigests, this.expectedIosBundleId, this.expectedIosTeamId})
      : expectedSignerDigests = List.unmodifiable(expectedSignerDigests);

  static final _sha256 = RegExp(r'^[0-9a-f]{64}$');
  static final _bundleId = RegExp(r'^[A-Za-z0-9.\-]{1,155}$');
  static final _teamId = RegExp(r'^[A-Z0-9]{10}$');

  /// Throws [SentomaruException] `configurationError` when a digest is not a SHA-256 (the SDK's normalization:
  /// `:` removed, lower case, 64 hex digits).
  void validate() {
    final bundleId = expectedIosBundleId;
    if (bundleId != null && !_bundleId.hasMatch(bundleId)) {
      throw const SentomaruException(
          SentomaruErrorCode.configurationError, 'expectedIosBundleId is not a bundle identifier');
    }
    final teamId = expectedIosTeamId;
    if (teamId != null && !_teamId.hasMatch(teamId)) {
      throw const SentomaruException(SentomaruErrorCode.configurationError, 'expectedIosTeamId is not a team id');
    }
    for (final d in expectedSignerDigests) {
      if (!_sha256.hasMatch(d.replaceAll(':', '').toLowerCase())) {
        throw const SentomaruException(
            SentomaruErrorCode.configurationError, 'expectedSignerDigests holds a value that is not a SHA-256');
      }
    }
  }
}

/// Plan 44 (Flutter parity): opt-in for the D-24 device threat capabilities of the catalog in
/// `SentomaruClient.collectSignalsSnapshot(deviceThreat: …)`, Android only: `a11y_risk`, `overlay`, `ime_untrusted`,
/// `synthetic_input`, `known_malware` and `sms_app_untrusted` (the default SMS app, reduced to a fixed result; 1.27.0).
/// Client-observed, evadable and consultive: evidence for the server, never a
/// decision in the app.
///
/// [riskyAccessibilityPackages] is the app's own list of accessibility services it treats as risky (empty: every enabled
/// service is `unlisted_present`, UNKNOWN, so a screen reader is never flagged); [knownInputMethodPackages] the keyboards it
/// trusts. Both are package names that stay in the app: no package name ever goes in a `detail`. `overlay` and
/// `synthetic_input` count only the touches of a marked screen (`SentomaruClient.markScreen`); `known_malware` reads the
/// list given to `SentomaruClient.updateMalwareList` (none: UNKNOWN `no_reference`). A value that is not a package name is
/// refused before the native call ([SentomaruErrorCode.configurationError]).
class DeviceThreatSignals {
  final List<String> riskyAccessibilityPackages;
  final List<String> knownInputMethodPackages;

  DeviceThreatSignals({List<String> riskyAccessibilityPackages = const [], List<String> knownInputMethodPackages = const []})
      : riskyAccessibilityPackages = List.unmodifiable(riskyAccessibilityPackages),
        knownInputMethodPackages = List.unmodifiable(knownInputMethodPackages);

  static final _package = RegExp(r'^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$');

  void validate() {
    for (final p in [...riskyAccessibilityPackages, ...knownInputMethodPackages]) {
      if (!_package.hasMatch(p)) {
        throw const SentomaruException(
            SentomaruErrorCode.configurationError, 'deviceThreat holds a value that is not a package name');
      }
    }
  }

  Map<String, Object> toArguments() => {
        'riskyAccessibilityPackages': riskyAccessibilityPackages,
        'knownInputMethodPackages': knownInputMethodPackages,
      };
}

/// D-05e: a signals snapshot in the wire format the server validates (`signals-observation-schema-v1.json`), for the
/// `x-sentomaru-signals` header. The interceptor signs that header when it is present (H3).
///
/// Client-observed and evadable: an instrumented process can rewrite any value before it is signed. `NOT_DETECTED`
/// means "not detected in this collection", never a clean device. Never an authorization: the server decides.
class SignalsSnapshot {
  /// Always [SentomaruSignalsCatalog.version].
  final String catalogVersion;

  /// When the native collection started (UTC).
  final DateTime collectedAt;

  /// How long the native collection took, never negative: on Android from a monotonic clock; on iOS (D-10e) from the
  /// wall clock (no boot-time API), so a clock change during the collection can skew it.
  final int durationMs;

  /// The observations as the native side returned them (or the UNSUPPORTED ones on a platform without them).
  final List<SignalObservation> observations;

  SignalsSnapshot({
    required this.collectedAt,
    required int durationMs,
    required List<SignalObservation> observations,
  })  : catalogVersion = SentomaruSignalsCatalog.version,
        durationMs = durationMs < 0 ? 0 : durationMs,
        observations = List.unmodifiable(observations);

  /// The wire map: `server_verified` ids of the catalog dropped, state in the server's name (`NOT_DETECTED`),
  /// `source` `client_observed`, instants in UTC ISO-8601, `detail` as a string map without null values.
  Map<String, Object> toMap() {
    final reserved = SentomaruSignalsCatalog.serverVerifiedIds;
    return {
      'catalogVersion': catalogVersion,
      'collectedAt': collectedAt.toUtc().toIso8601String(),
      'durationMs': durationMs,
      'observations': [
        for (final o in observations)
          if (!reserved.contains(o.capabilityId.toLowerCase()))
            {
              'capabilityId': o.capabilityId,
              'version': o.version,
              'state': o.state.wireName,
              'source': 'client_observed',
              'observedAt': o.observedAt.toUtc().toIso8601String(),
              'detail': <String, String>{
                for (final e in o.data.entries)
                  if (e.value != null) e.key: '${e.value}',
              },
            },
      ],
    };
  }

  /// [toMap] as JSON. Pass it through `encodeSignalsHeader` (or let the interceptor do it) for the header value.
  String toJson() => jsonEncode(toMap());
}
