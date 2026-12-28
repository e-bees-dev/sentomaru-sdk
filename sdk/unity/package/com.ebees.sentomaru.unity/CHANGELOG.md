# Changelog

## 1.0.0-rc.6

Release candidate, prepared on 27 December 2026 and not published; not for external customers. Not proven on a physical device.

- `compat.json`, `package.json` and the Android wrapper dependency point to `1.0.0-rc.6` (carries the Android `#945` `sentomaru-tx-v3` fix).

## 1.0.0-rc.5

Release candidate, prepared on 23 December 2026 and not published; not for external customers. Not proven on a physical device. The Unity package has never been published, so the 1.0.0-rc.4 section below ships with it.

- Plan 44, F1-6 (additive, nothing published): the facade takes `CollectSignalsSnapshotAsync(virtualized: true)`, which adds
  `app_virtualized` on Android (`unsupported` on iOS, never "clean"). Nothing on a device.
- `compat.json`, `package.json` and the Android wrapper dependency point to `1.0.0-rc.5`.
- The Android module now declares what the shared hybrid core needs for transaction and offline signing (#840): `androidx.biometric` is `compileOnly`, and `collectUnityLibs` no longer copies what appcompat 1.6.1 of Unity 6.3 already resolves.
- The signed `.tgz` goes to the private S3 bucket (`unity-release.yml`), not to CodeArtifact.

## 1.0.0-rc.4

Not published. Moves with the aligned SDK train to `1.0.0-rc.4`: `compat.json`, `package.json`, and the Android wrapper dependency point to `1.0.0-rc.4`. No public API change in the package.

## 1.0.0-rc.3

Updates the Android SDK dependency to the internal 1.0.0-rc.3 candidate. The Unity package remains unpublished.

- G14 (#754, additive, nothing published): `SentomaruPins` (the `network-pinning` profile section, the React Native Android rules and field paths), `SentomaruUnityPinning.Apply(request, pins)` and `SentomaruPinnedCertificateHandler` for `UnityWebRequest`; `SentomaruPinningRefusedException` has the Android `cleartext`/`trailing_dot` reasons and messages. No new dependency. Host tests only (`sdk/dotnet/Sentomaru.Hybrid.Unity.Tests/PinningTests.cs`); the UnityEngine glue, a TLS handshake, the editor and a device are not proven.
- G14 (#754): `SentomaruPins` and `SentomaruPinningRefusedException` moved to the `Sentomaru.Hybrid` facade (namespace `Sentomaru.Hybrid`, shared with .NET/MAUI); the package copies the facade as before. Unpublished, so no alias is kept.

## 1.0.0-rc.2

`x-sentomaru-location` passed in `optional` of `SignAsync` is covered by the request signature when the native SDK includes issue #507 front 2 (an older native SDK refuses it with `InvalidRequest:HEADER_NAME`). The package collects no location. The Event lab sample now signs it.

Not published. The wrappers name themselves in the enrollment's `sdkModes.sdk` (plano 43, lacuna 8): `WrapperDeclaringNativeSentomaru` sits under the `initialize` lock and sends `sdkWrapper = "unity"`, so the native core declares `sentomaru_android+unity` or `sentomaru_ios+unity`; the game cannot choose the name. Informational only. `compat.json` follows the Android SDK `1.0.0-rc.2`.

Also in this unpublished rc (plan 44): the hybrid `session` option reaches the native layer, and `CollectSignalsSnapshotAsync` of the facade takes `session`, `screen` and `deviceThreat` (`DeviceThreatSignals`, the game's own package lists), forwarded to the native core; `null` = off, and the previous signature still binds. On Android they add the session, screen and threat detectors; on iOS `call_active` and `screen_shared`, and `deviceThreat` is ignored. The facade also has `MarkScreenAsync`, `UnmarkScreenAsync` and `UpdateMalwareListAsync`; they are the contract's `markScreen`, `unmarkScreen` and `updateMalwareList`, moved out of `flutterOnly` (the contract first went above `1.0.0-rc.1` in the 1.0.0-rc.2 pre-release of 08/12/2026 (source of tag `v1.0.0-rc.2` of `e-bees-dev/sentomaru-sdk`; the Unity package itself is not published)). On Android the transport attaches the player's Activity to the core's screen marks, so a marked screen's touches feed `overlay`, `injected_touch` and the BehaviorMonitor; `secure` adds FLAG_SECURE. The signed list is what `known_malware` reads. On iOS the core checks the screen id and does nothing else. A bad id or a refused list is `ConfigurationError`. `SentomaruCapabilities` lists the three methods for both platforms. Advisory, evidence only; nothing measured on a device. The version stayed at `1.0.0-rc.2` because the tree may be at most one rc ahead of the Action's release target (`sdk/published-versions.json`, then `1.0.0-rc.1`; `1.0.0-rc.2` since 08/12/2026).

## 1.0.0-rc.1

The SDKs restarted at 1.0.0-rc.1; this is the former 0.1.0-rc.1 renumbered (nothing was published under the old number). Adds `SentomaruCapabilities`, `SignalsHeader` and the EventLab sample. Proven on device with Unity 6000.3.28f1 (Android and iOS smoke); Unity 2022.3 not proven; see `Documentation~/index.md`. Also `SentomaruReattestation.RunIfDueAsync` and EditMode tests (`Tests/Editor`; 10/10 pass in Unity 6000.3.28f1 and 2022.3.62f3 batch mode) and the Integration sample (compiles in 6000.3.28f1; not executed), 25 EditMode and 3 PlayMode tests (pass in 2022.3.62f3 and 6000.3.28f1), the `example` project with a debug-APK build script, and the SBOM and release set tooling. The Android library set no longer ships `androidx.*` and a `kotlin-stdlib` jar (Unity's Gradle project provides androidx). Unity's own kotlin-stdlib 1.7.10 lacks `kotlin.enums.EnumEntriesKt` and crashed `initialize` on a device (Unity 6000.3.28f1, 28/11/2026), so an Editor step (`SentomaruAndroidGradlePatch`; logs what it changes, skips when the generated Gradle already declares a `kotlin-stdlib`, off with the scripting define `SENTOMARU_NO_KOTLIN_STDLIB_PATCH`, on by default) now adds `kotlin-stdlib:2.2.20` from Maven to the generated Gradle project (the player build needs Maven Central); the SBOM lists it as external to the tarball. Device proof (Android 15, Unity 6000.3.28f1, development build): `initialize`, signals, enroll, renewal, key rotation, a signed request and the policy-event run work. `SentomaruUnityWebRequest.SignAsync` used to set headers on a pool thread (`UnityException`) and now resumes on the caller's context (PlayMode test). The app's `applicationId` must be the one declared in your Sentomaru scope. The Android module pins `androidx.security:security-crypto` to 1.1.0-alpha06 because the Gradle plugin of Unity 2022.3 (AGP 7.4.2) refuses 1.1.0; the lab also ran on a device with Unity 2022.3.62f3 and 6000.3.28f1 after the pin (release build).

## 0.1.0-rc.1

First candidate. Android and iOS adapters over `hybrid-bridge-v1`, `UnityWebRequest` signing helper, null adapter for unsupported platforms. Not yet run in a Unity Editor or on a device; see `Documentation~/index.md`.
