# L14: R8 rules of the perf-app `perfRelease` variant (lab build, never published).
# Activities and the application are kept by the manifest. The instrumented tests (journey, latency, memory) call the
# perf-app's own helpers by name, so those stay. The SDK stays minified; only the few internals the tests reach are kept.
-keep class br.com.ebees.sentomaru.perf.** { *; }
# The instrumented tests are minified in their own pass against the app's names: Kotlin runtime types they call (lambda base
# class, intrinsics) must keep the same members in the app, or the test process dies with NoSuchMethodError.
-keep class kotlin.** { *; }
-keep class okhttp3.** { *; }
-keep class okio.** { *; }
# SDK internals the other instrumented tests reach directly (signals and key tests), kept with their members.
-keep class br.com.ebees.sentomaru.signals.ApkFile { *; }
-keep class br.com.ebees.sentomaru.signals.InstalledApks { *; }
-keep class br.com.ebees.sentomaru.signals.SentomaruServerResponseEvent { *; }
-keep class br.com.ebees.sentomaru.signals.CodeDigestCache { *; }
-keep class br.com.ebees.sentomaru.signals.ApkCodeDigests { *; }
-keep class br.com.ebees.sentomaru.signals.ApkCodeDigests$** { *; }
-keep class br.com.ebees.sentomaru.signals.SignalsCollector$Companion { *; }
-keep class br.com.ebees.sentomaru.sdk.AndroidInstallationKeys { *; }
-keep class br.com.ebees.sentomaru.sdk.KeyMaterial { *; }
-keep class br.com.ebees.sentomaru.signals.CodeDigestCache$Companion { *; }
# androidx.test references compile-time-only annotations (error-prone); not needed at run time.
-dontwarn com.google.errorprone.annotations.**
