package br.com.ebees.sentomaru.signals

import android.content.Context
import android.os.Looper
import br.com.ebees.sentomaru.signals.detectors.*
import java.time.Clock

/**
 * Coordinator for collecting signals snapshot within budgeted time constraints.
 *
 * With `deadlineMs` (the D-05 opt-in) the collector refuses the main thread (`snapshot` throws
 * `IllegalStateException` before any detector runs) and times each detector on a monotonic clock. The deadline is
 * not preemptive: detectors run in order on the calling thread and none is interrupted, so a detector that hangs
 * stalls the collection. A detector that ends past the deadline and found something (DETECTED) keeps its state and its
 * detail, plus `timeout=late` (#849): the detector already ran to the end, so the positive costs nothing more, and the
 * mark tells the policy and the report it came after the deadline. Any other late result (NOT_DETECTED, UNKNOWN,
 * ERROR) is reported UNKNOWN with detail `timeout=overrun` (that late result is deliberately discarded and given back
 * with [SignalDetector.discarded]: past the deadline the collector does not vouch for it, and it is never read as
 * clean). The ones not started before the deadline are UNKNOWN `timeout=skipped`, and the collection goes on. This holds
 * for every capability. The collector never reorders the list it was given: the ones at the end are the ones skipped
 * under a tight deadline, so the app puts first what it most needs (with a deadline, [instrumentationDetectors] and
 * [nativeHookDetectors] go before the RASP and app integrity lists, since the instrumentation they look for is what
 * slows the process down). Without `deadlineMs` (`SignalsCollector()`, the frozen path the J-04 measures) nothing is
 * refused or replaced, as before the D-05.
 *
 * In both modes a detector that throws (an `Error` included, e.g. `AbstractMethodError` from an environment compiled
 * before the D-05; never a `VirtualMachineError`) is reported ERROR with an empty detail, and the collection goes on.
 * The main-thread refusal is covered on the JVM by `SignalsCollectorDeadlineTest`; the StrictMode test
 * (`perf-app`, `SignalsStrictModeInstrumentedTest`) runs only on a device, with the D-05c.
 */
class SignalsCollector @JvmOverloads constructor(
    private val clock: Clock = Clock.systemUTC(),
    val detectors: List<SignalDetector> = defaultDetectors(clock),
    val deadlineMs: Long? = null,
    private val monotonicNanos: () -> Long = System::nanoTime,
    private val onMainThread: () -> Boolean = ::isAndroidMainThread,
) {
    /**
     * D-15a, opt-in: receives every snapshot this collector makes and emits signal events (see [SentomaruSignalEvents]),
     * e.g. `SignalsCollector(...).apply { events = signalEvents }`. Null (the default) = no events, as before. A property,
     * not a constructor parameter, so the constructor (and a trailing lambda for `onMainThread`) is unchanged.
     */
    @Volatile
    var events: SentomaruSignalEvents? = null

    init {
        val ids = detectors.map { it.capabilityId.lowercase() }
        require(ids.size == ids.toSet().size) { "Duplicate capabilityId in detectors" }
        require(deadlineMs == null || deadlineMs > 0) { "deadlineMs must be positive" }
    }

    companion object {
        const val CATALOG_VERSION = SignalsCatalog.VERSION
        const val OVERALL_BUDGET_MS = 50L

        /**
         * Per-collection deadline for a collection with the D-05 detectors: the cold p95 goal of the D-05c, and at
         * least the sum of the catalog `budgetMs` of all twelve capabilities. Kept after the D-05c measurement on the
         * the reference device (cold p95 84 ms; a cold run that overruns is reported, not failed).
         */
        const val RASP_DEADLINE_MS = 100L

        fun defaultDetectors(
            clock: Clock = Clock.systemUTC(),
            env: PlatformEnvironment = AndroidPlatformEnvironment,
        ): List<SignalDetector> = listOf(
            DebugAttachedDetector(clock, env),
            EmulatorDetector(clock, env),
            RootIndicatedDetector(clock, env),
            AppSigningDigestDetector(clock, env),
            InstallerSourceDetector(clock, env),
            OsVersionDetector(clock, env),
        )

        /**
         * D-05 RASP detectors (catalog 1.3.0), opt-in: never part of `defaultDetectors()`. Use with a deadline, e.g.
         * `SignalsCollector(detectors = defaultDetectors() + raspDetectors(), deadlineMs = RASP_DEADLINE_MS)`.
         */
        fun raspDetectors(
            clock: Clock = Clock.systemUTC(),
            env: PlatformEnvironment = AndroidPlatformEnvironment,
        ): List<SignalDetector> = listOf(
            DebuggerAttachedDetector(clock, env),
            AppDebuggableDetector(clock, env),
            DevSettingsEnabledDetector(clock, env),
            RootArtifactsDetector(clock, env),
            EmulatorIndicatedDetector(clock, env),
            HookFrameworkJavaDetector(clock, env),
        )

        /**
         * D-12c: sum of the catalog `budgetMs` of the three app integrity capabilities. A collection that adds them
         * gives its deadline this much more, e.g. `deadlineMs = RASP_DEADLINE_MS + APP_INTEGRITY_BUDGET_MS`.
         * Provisional until the D-12d measures them.
         */
        const val APP_INTEGRITY_BUDGET_MS = 35L

        /**
         * D-12c app integrity detectors (catalog 1.5.0), opt-in: never part of `defaultDetectors()` nor of
         * `raspDetectors()`. `app_signer_mismatch` compares the signing certificates with [expectedSignerDigests]
         * (empty = UNKNOWN `no_reference`), `installer_class` reads the installer class and `code_integrity` sends the
         * aggregate of the installed code, hashed in the background ([codeDigests]) and never on the main thread.
         * Use with a deadline, e.g. `SignalsCollector(detectors = defaultDetectors() + appIntegrityDetectors(listOf(digest)),
         * deadlineMs = RASP_DEADLINE_MS + APP_INTEGRITY_BUDGET_MS)`.
         */
        @JvmStatic
        @JvmOverloads
        fun appIntegrityDetectors(
            expectedSignerDigests: Collection<String>,
            clock: Clock = Clock.systemUTC(),
            env: PlatformEnvironment = AndroidPlatformEnvironment,
            codeDigests: CodeDigestCache = CodeDigestCache.shared,
        ): List<SignalDetector> = listOf(
            AppSignerMismatchDetector(expectedSignerDigests, clock, env),
            InstallerClassDetector(clock, env),
            CodeIntegrityDetector(clock, env, codeDigests),
        )

        /**
         * D-24: sum of the catalog `budgetMs` of the six device threat capabilities (`sms_app_untrusted`, #914, added 3). A collection that adds them gives
         * its deadline this much more. Provisional until measured on a device.
         */
        const val DEVICE_THREAT_BUDGET_MS = 25L

        /**
         * D-24 device threat detectors (catalog 1.8.0; `known_malware` in 1.9.0), consultive and opt-in: never part of
         * the other lists.
         * [riskyAccessibilityPackages] is the app's list for `a11y_risk` (empty: it never gives `listed`),
         * [knownInputMethodPackages] the app's list of keyboards for `ime_untrusted` (empty: UNKNOWN `no_reference`);
         * `overlay` reads [touchMonitor], fed by the app's marked screens; `known_malware` reads [malwareLists] (no
         * valid list: UNKNOWN `no_reference`); `sms_app_untrusted` (#914) reads the default SMS app and the same
         * [malwareLists]. No service, keyboard or package name leaves the detectors. Use with a deadline, e.g. `deadlineMs = RASP_DEADLINE_MS + DEVICE_THREAT_BUDGET_MS`.
         */
        @JvmStatic
        @JvmOverloads
        fun deviceThreatDetectors(
            riskyAccessibilityPackages: Collection<String> = emptyList(),
            knownInputMethodPackages: Collection<String> = emptyList(),
            touchMonitor: ObscuredTouchMonitor = ObscuredTouchMonitor.shared,
            clock: Clock = Clock.systemUTC(),
            env: PlatformEnvironment = AndroidPlatformEnvironment,
            malwareLists: MalwareListStore = MalwareListStore.shared,
        ): List<SignalDetector> = listOf(
            A11yRiskDetector(riskyAccessibilityPackages, clock, env),
            OverlayDetector(touchMonitor, clock),
            ImeUntrustedDetector(knownInputMethodPackages, clock, env),
            SyntheticInputDetector(clock, env, touchMonitor),
            KnownMalwareDetector(malwareLists, clock, env),
            SmsAppUntrustedDetector(malwareLists, clock, env),
        )

        /**
         * D-20: sum of the catalog `budgetMs` of the two screen capabilities. Provisional until measured on a device.
         */
        const val SCREEN_BUDGET_MS = 4L

        /**
         * D-20 screen detectors (catalog 1.10.0), consultive and opt-in: never part of the other lists. `screen_capture`
         * reads [captureMonitor], fed by the [ScreenShield] the app installs on its marked screens; `screen_shared`
         * reads the visible displays and (API 35) the recording state. Only fixed codes leave the detectors. Use with
         * a deadline, e.g. `deadlineMs = RASP_DEADLINE_MS + SCREEN_BUDGET_MS`.
         */
        @JvmStatic
        @JvmOverloads
        fun screenDetectors(
            captureMonitor: ScreenCaptureMonitor = ScreenCaptureMonitor.shared,
            clock: Clock = Clock.systemUTC(),
            env: PlatformEnvironment = AndroidPlatformEnvironment,
        ): List<SignalDetector> = listOf(
            ScreenCaptureDetector(captureMonitor, clock, env),
            ScreenSharedDetector(clock, env),
        )

        /** F-07/F-08: sum of the catalog `budgetMs` of the two session capabilities. Provisional until measured on a device. */
        const val SESSION_BUDGET_MS = 6L

        /**
         * F-07/F-08 session context detectors (catalog 1.13.0), consultive and opt-in: never part of the other lists.
         * `location_mock` reads the origin flag of the last known location only when the app already holds a location
         * permission (the SDK never asks for it); `call_active` reads the system audio mode. Only fixed result codes
         * leave the detectors. Use with a deadline, e.g. `deadlineMs = RASP_DEADLINE_MS + SESSION_BUDGET_MS`.
         */
        @JvmStatic
        @JvmOverloads
        fun sessionDetectors(
            clock: Clock = Clock.systemUTC(),
            env: PlatformEnvironment = AndroidPlatformEnvironment,
        ): List<SignalDetector> = listOf(
            LocationMockDetector(clock, env),
            CallActiveDetector(clock, env),
        )

        /** D-19: catalog `budgetMs` of `native_instrumentation`. Provisional until measured on a device. */
        const val INSTRUMENTATION_BUDGET_MS = 25L

        /**
         * D-19 native instrumentation detector (catalog 1.16.0), consultive and opt-in: never part of the other lists.
         * Reads `/proc/self/{status,maps,task}` and one local TCP probe; only fixed indicator codes leave the detector.
         * Use with a deadline, e.g. `deadlineMs = RASP_DEADLINE_MS + INSTRUMENTATION_BUDGET_MS`, and then put it first in
         * the list, before [raspDetectors] and [appIntegrityDetectors] (#849): the instrumentation it looks for slows the
         * process down, and the collector runs the list in the order given, so the last ones are skipped. E.g.
         * `instrumentationDetectors() + nativeHookDetectors() + defaultDetectors() + raspDetectors()`.
         */
        @JvmStatic
        @JvmOverloads
        fun instrumentationDetectors(clock: Clock = Clock.systemUTC()): List<SignalDetector> =
            listOf(NativeInstrumentationDetector(clock))

        /** Android RASP: catalog `budgetMs` of `native_injection`. Provisional until measured on a device. */
        const val INJECTION_BUDGET_MS = 10L

        /**
         * Android RASP native injection detector (catalog 1.19.0), consultive and opt-in: never part of the other lists. Reads
         * `/proc/self/maps` and `LD_PRELOAD`; only fixed indicator codes leave the detector. Use with a deadline that adds
         * [INJECTION_BUDGET_MS].
         */
        @JvmStatic
        @JvmOverloads
        fun injectionDetectors(clock: Clock = Clock.systemUTC()): List<SignalDetector> =
            listOf(NativeInjectionDetector(clock))

        /** Android RASP: catalog `budgetMs` of `boot_integrity`. Provisional until measured on a device. */
        const val BOOT_BUDGET_MS = 5L

        /**
         * Android RASP boot-chain detector (catalog 1.20.0), consultive and opt-in: never part of the other lists. Reads
         * `/proc/cmdline` and `/sys/fs/selinux/enforce`; only fixed indicator codes leave the detector. Use with a deadline
         * that adds [BOOT_BUDGET_MS].
         */
        @JvmStatic
        @JvmOverloads
        fun bootDetectors(clock: Clock = Clock.systemUTC()): List<SignalDetector> =
            listOf(BootIntegrityDetector(clock))

        /** Android RASP: catalog `budgetMs` of `app_virtualized`. Provisional until measured on a device. */
        const val VIRTUAL_BUDGET_MS = 3L

        /**
         * Android RASP virtual-container detector (catalog 1.21.0), consultive and opt-in: never part of the other lists. Reads
         * only what the app's own Context reports; only fixed indicator codes leave the detector. Use with a deadline that adds
         * [VIRTUAL_BUDGET_MS].
         */
        @JvmStatic
        @JvmOverloads
        fun virtualDetectors(clock: Clock = Clock.systemUTC()): List<SignalDetector> =
            listOf(AppVirtualizedDetector(clock))

        /** G13 Android RASP: catalog `budgetMs` of `native_hook_indicated`. Provisional until measured on a device. */
        const val NATIVE_HOOK_BUDGET_MS = 30L

        /**
         * G13 Android RASP native-hook detector (catalog 1.23.0), consultive, heuristic and opt-in: never part of the other lists.
         * Reads `/proc/self/{maps,task}`, the libc file named by `maps` and the same bytes of `/proc/self/mem`; only fixed indicator
         * codes leave the detector. Use with a deadline that adds [NATIVE_HOOK_BUDGET_MS], and then put it first in the list
         * (with [instrumentationDetectors]), before [raspDetectors] and [appIntegrityDetectors] (#849): the collector never
         * reorders the list it was given, and the last ones are the ones skipped when the hooks slow the process down.
         */
        @JvmStatic
        @JvmOverloads
        fun nativeHookDetectors(clock: Clock = Clock.systemUTC()): List<SignalDetector> =
            listOf(NativeHookDetector(clock))

        private fun isAndroidMainThread(): Boolean = Looper.getMainLooper()?.isCurrentThread == true
    }

    /**
     * Each observation's `observedAt` is the instant its own detector ran in this call (never a cached or reused
     * value); `collectedAt` is the start of the collection, so `observedAt >= collectedAt`.
     */
    fun snapshot(context: Context): SignalsSnapshot {
        val deadline = deadlineMs
        if (deadline != null) check(!onMainThread()) { "Signals collection must not run on the main thread" }
        val start = monotonicNanos()
        val collectedAt = clock.instant().toString()
        val observations = if (deadline == null) {
            detectors.map { detectGuarded(it, context) }
        } else {
            val deadlineAt = start + deadline * 1_000_000L
            detectors.map { detector ->
                if (monotonicNanos() - deadlineAt >= 0) return@map timedOut(detector, "skipped")
                val observation = detectGuarded(detector, context)
                when {
                    monotonicNanos() - deadlineAt <= 0 -> observation
                    // #849: a late positive is the detector's own finding and is kept, marked; it is not given back.
                    observation.state == SignalState.DETECTED -> observation.copy(detail = observation.detail + ("timeout" to "late"))
                    else -> { giveBack(detector); timedOut(detector, "overrun") }
                }
            }
        }
        val durationMs = (monotonicNanos() - start) / 1_000_000L

        val snapshot = SignalsSnapshot(
            catalogVersion = CATALOG_VERSION,
            collectedAt = collectedAt,
            durationMs = durationMs,
            observations = observations,
        )
        events?.observe(snapshot) // never throws: a listener's failure never reaches the collection
        return snapshot
    }

    // Backstop: a detector that throws costs only its own capability. The frozen detectors catch Exception themselves,
    // so for them this only changes an Error (which used to escape the collection) into ERROR.
    private fun detectGuarded(detector: SignalDetector, context: Context): SignalObservation = try {
        detector.detect(context)
    } catch (e: VirtualMachineError) {
        throw e
    } catch (e: Throwable) {
        if (e is InterruptedException) Thread.currentThread().interrupt()
        giveBack(detector)
        SignalObservation(
            capabilityId = detector.capabilityId,
            version = detector.version,
            state = SignalState.ERROR,
            source = "client_observed",
            observedAt = clock.instant().toString(),
        )
    }

    // A late result that is not DETECTED is discarded (past the deadline the collector does not vouch for it, and it is
    // never clean), and so is a read that threw: the detector puts back what the read consumed. A late DETECTED is kept
    // (`timeout=late`) and never given back, since the collection used it.
    private fun giveBack(detector: SignalDetector) { try { detector.discarded() } catch (_: Exception) { /* a failed give-back costs only that window */ } }

    private fun timedOut(detector: SignalDetector, reason: String) = SignalObservation(
        capabilityId = detector.capabilityId,
        version = detector.version,
        state = SignalState.UNKNOWN,
        source = "client_observed",
        observedAt = clock.instant().toString(),
        detail = mapOf("timeout" to reason),
    )
}
