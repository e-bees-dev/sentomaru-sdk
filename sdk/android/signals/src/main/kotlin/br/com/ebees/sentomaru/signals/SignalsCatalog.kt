package br.com.ebees.sentomaru.signals

/**
 * Definition of a capability registered in the signals catalog.
 */
data class CapabilityDefinition(
    val capabilityId: String,
    val version: String,
    val description: String,
    val source: String,
    val supportedPlatforms: List<String>,
    val minSdk: Int,
    val supportedStates: List<SignalState>,
    val budgetMs: Long,
    val limitations: String,
)

/**
 * The client_observed part of the contract catalog `contracts/sdk/signals-catalog-v1.json` (the server_verified
 * capabilities are set by the API, never by the SDK). `SignalsCatalogContractTest` compares it with the JSON.
 */
object SignalsCatalog {
    const val VERSION = "1.28.0"

    /** Catalog 1.0.0 capabilities, frozen until the J-04 report: `SignalsCollector.defaultDetectors()`. */
    val DEFAULT_CAPABILITY_IDS: List<String> = listOf(
        "debug_attached", "emulator_detected", "root_indicated", "app_signing_digest", "installer_source", "os_version",
    )

    /** D-05 (catalog 1.3.0) capabilities, opt-in: `SignalsCollector.raspDetectors()`. */
    val RASP_CAPABILITY_IDS: List<String> = listOf(
        "debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts", "emulator_indicated",
        "hook_framework_java",
    )

    /** D-12c (catalog 1.5.0) capabilities, opt-in: `SignalsCollector.appIntegrityDetectors(...)`. */
    val APP_INTEGRITY_CAPABILITY_IDS: List<String> = listOf("app_signer_mismatch", "installer_class", "code_integrity")

    /**
     * D-24 (catalog 1.8.0) consultive device threat capabilities, opt-in: `SignalsCollector.deviceThreatDetectors(...)`.
     * `sms_app_untrusted` joined the group in catalog 1.27.0 (#914).
     */
    val DEVICE_THREAT_CAPABILITY_IDS: List<String> =
        listOf("a11y_risk", "overlay", "ime_untrusted", "synthetic_input", "known_malware", "sms_app_untrusted")

    /** D-20 (catalog 1.10.0) consultive screen capabilities, opt-in: `SignalsCollector.screenDetectors(...)`. */
    val SCREEN_CAPABILITY_IDS: List<String> = listOf("screen_capture", "screen_shared")

    /** F-07/F-08 (catalog 1.13.0) consultive session context capabilities, opt-in: `SignalsCollector.sessionDetectors(...)`. */
    val SESSION_CAPABILITY_IDS: List<String> = listOf("location_mock", "call_active")

    /** D-19 (catalog 1.16.0) consultive instrumentation capability, opt-in: `SignalsCollector.instrumentationDetectors()`. */
    val INSTRUMENTATION_CAPABILITY_IDS: List<String> = listOf("native_instrumentation")

    /** Android RASP (catalog 1.19.0) consultive native injection capability, opt-in: `SignalsCollector.injectionDetectors()`. */
    val INJECTION_CAPABILITY_IDS: List<String> = listOf("native_injection")

    /** Android RASP (catalog 1.20.0) consultive boot-chain capability, opt-in: `SignalsCollector.bootDetectors()`. */
    val BOOT_CAPABILITY_IDS: List<String> = listOf("boot_integrity")

    /** Android RASP (catalog 1.21.0) consultive virtual-container capability, opt-in: `SignalsCollector.virtualDetectors()`. */
    val VIRTUAL_CAPABILITY_IDS: List<String> = listOf("app_virtualized")

    /** G13 Android RASP (catalog 1.23.0) consultive, heuristic native-hook capability, opt-in: `SignalsCollector.nativeHookDetectors()`. */
    val NATIVE_HOOK_CAPABILITY_IDS: List<String> = listOf("native_hook_indicated")

    /**
     * D-15a: the closed `type` of a `SentomaruSignalEvent` per capability. Only the D-05, D-12c, D-19, native_injection, boot_integrity, app_virtualized and native_hook_indicated capabilities emit
     * events; the six catalog 1.0.0 ones never do (`installer_source` carries a package name and `app_signing_digest` a
     * digest in their detail, and both are frozen).
     */
    val EVENT_TYPES: Map<String, String> = linkedMapOf(
        "debugger_attached" to "debugger",
        "app_debuggable" to "debuggable_build",
        "dev_settings_enabled" to "developer_options",
        "root_artifacts" to "root_artifacts",
        "emulator_indicated" to "emulator",
        "hook_framework_java" to "hook_framework_java",
        "app_signer_mismatch" to "app_signer",
        "code_integrity" to "code_integrity",
        "installer_class" to "installer_class",
        "a11y_risk" to "accessibility_risk",
        "overlay" to "overlay",
        "ime_untrusted" to "ime_untrusted",
        "synthetic_input" to "synthetic_input",
        "known_malware" to "known_malware",
        "sms_app_untrusted" to "sms_app_untrusted",
        "screen_capture" to "screen_capture",
        "screen_shared" to "screen_shared",
        "location_mock" to "location_mock",
        "call_active" to "call_active",
        "native_instrumentation" to "native_instrumentation",
        "native_injection" to "native_injection",
        "boot_integrity" to "boot_integrity",
        "app_virtualized" to "app_virtualized",
        "native_hook_indicated" to "native_hook",
    )

    /**
     * D-15a: the only reason codes a `SentomaruSignalEvent` may carry, per capability: the fixed check codes of each
     * detector (indicators), `partial` when a check did not run, `timeout` when the collector's deadline replaced the
     * observation (or marked a DETECTED kept past it, #849), the `result` of `app_signer_mismatch`, the classes of
     * `installer_class` (`class_*`, `initiator_*`) and the `reason`/`cause` codes of `code_integrity`. Never a count, digest, aggregate, path, package name or free
     * text. `SignalEventsTest` checks that every code the detectors emit (RASP and app-integrity detectors, by
     * doubles) is listed here, and locks the lists. The lists live only in the SDK: they are not in the catalog JSON,
     * the server, the Flutter plugin nor the Console, and the catalog version does not change with them. Changing a
     * list is a new version of its capability.
     */
    val EVENT_REASON_CODES: Map<String, Set<String>> = linkedMapOf(
        "debugger_attached" to setOf("jdwp_connected", "jdwp_waiting", "partial", "timeout"),
        "app_debuggable" to setOf("flag_debuggable", "partial", "timeout"),
        "dev_settings_enabled" to setOf("adb_enabled", "development_settings", "partial", "timeout"),
        "root_artifacts" to setOf(
            "su_path", "manager_path", "build_props", "test_keys", "build_type", "root_package", "mountinfo", "partial",
            "timeout",
        ),
        "emulator_indicated" to setOf("build_props", "qemu_device", "sensor_missing", "partial", "timeout"),
        "hook_framework_java" to setOf("xposed_class", "hook_frame", "partial", "timeout"),
        "app_signer_mismatch" to setOf("match", "mismatch", "no_reference", "unreadable", "timeout"),
        "installer_class" to setOf(
            "class_play", "class_none", "class_other", "class_unknown",
            "initiator_play", "initiator_none", "initiator_other", "initiator_unknown", "timeout",
        ),
        "code_integrity" to setOf(
            "not_compared", "timeout", "partial", "main_thread", "apk_list", "executor", "hash_failed", "apk_unreadable",
            "duplicate_entry", "entry_unreadable", "no_code_files", "too_large", "too_many_files",
        ),
        "a11y_risk" to setOf("none", "listed", "unlisted_present", "partial", "timeout"),
        "overlay" to setOf("obscured", "clear", "no_touches", "timeout"),
        "ime_untrusted" to setOf("known", "unknown", "no_reference", "partial", "timeout"),
        "synthetic_input" to setOf("virtual_pointer", "injected_touch", "partial", "timeout"),
        "known_malware" to setOf("matched", "clear", "no_reference", "partial", "timeout"),
        "sms_app_untrusted" to setOf("no_telephony", "no_default", "system", "listed", "third_party", "partial", "timeout"),
        "screen_capture" to setOf("captured", "none", "no_screens", "timeout"),
        "screen_shared" to setOf("presentation_display", "secondary_display", "screen_recording", "partial", "timeout"),
        "location_mock" to setOf("mock_flagged", "clean", "no_permission", "no_fix", "partial", "timeout"),
        "call_active" to setOf("cellular", "communication", "none", "partial", "timeout"),
        "native_instrumentation" to setOf(
            "tracer_attached", "frida_map", "hook_map", "frida_thread", "frida_port", "partial", "timeout",
        ),
        "native_injection" to setOf("ld_preload", "foreign_lib", "app_data_lib", "memfd_lib", "partial", "timeout"),
        "boot_integrity" to setOf("bootloader_unlocked", "boot_state_custom", "selinux_permissive", "partial", "timeout"),
        "app_virtualized" to setOf("data_dir_foreign", "source_dir_foreign", "uid_mismatch", "partial", "timeout"),
        "native_hook_indicated" to setOf("frida_map", "frida_thread", "glib_thread", "libc_prologue", "partial", "timeout"),
    )

    /**
     * Root-manager packages `root_artifacts` 1.0.0 looks up, the only `<queries>` entries, in the opt-in
     * `signals-rasp` manifest (never QUERY_ALL_PACKAGES; `SignalsManifestTest` keeps both equal). Changing the list is
     * a new `root_artifacts` version. A manager installed under a randomized package name is not visible.
     */
    val ROOT_MANAGER_PACKAGES: List<String> = listOf(
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "io.github.huskydg.magisk",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.noshufou.android.su",
        "com.thirdparty.superuser",
        "com.kingroot.kinguser",
    )

    val CAPABILITIES: List<CapabilityDefinition> = listOf(
        CapabilityDefinition(
            capabilityId = "debug_attached",
            version = "1.0.0",
            description = "Indicates whether a debugger is currently attached or app is running in debug mode.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Observes android.os.Debug.isDebuggerConnected() and FLAG_DEBUGGABLE; does not detect ptrace hooks attached outside the JVM runtime. iOS (D-10e, catalog 1.7.0): P_TRACED of the process read by sysctl KERN_PROC_PID, detail debugger_connected only (no debug-build flag on iOS); ERROR when the call fails. A debugger that hides P_TRACED, or a hook on sysctl, is not seen.",
        ),
        CapabilityDefinition(
            capabilityId = "emulator_detected",
            version = "1.0.0",
            description = "Detects well-known indicators of a generic Android emulator, the iOS simulator or virtualized execution environments.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Inspects Build properties (FINGERPRINT, MODEL, HARDWARE, PRODUCT, MANUFACTURER); sophisticated emulators spoofing authentic OEM properties may not be detected locally. iOS (D-10e, catalog 1.7.0): decided by how the app was built, not by probing the device: a simulator build is DETECTED (matched_indicators=simulator), an iOS build on an iPhone or iPad NOT_DETECTED (matched_indicators=none), and an iOS app running on a Mac (Mac Catalyst, iPhone app on Apple silicon) UNKNOWN (reason=not_ios_device). A virtualized or emulated iOS device is not detected.",
        ),
        CapabilityDefinition(
            capabilityId = "root_indicated",
            version = "1.0.0",
            description = "Checks for common presence of test-keys in build tags or known root binaries in standard system locations without spawning shell processes (on iOS, known jailbreak artifacts).",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.ERROR),
            budgetMs = 10L,
            limitations = "Checks standard paths (/system/bin/su, /sbin/su, etc.) and Build.TAGS. Hidden root (Magisk Zygisk, KernelSU) bypassing standard file visibility will not be detected locally. iOS (D-10e, catalog 1.7.0): only on an iPhone or iPad: known rootful and rootless jailbreak paths, a write outside the app sandbox and hooking libraries in the dyld image list, detail jb_path, sandbox_write and hooking_library (true or false), the result reused for 60 s per process; the simulator (reason=simulator) and an iOS app on a Mac (reason=not_ios_device) are UNKNOWN, never NOT_DETECTED. A hidden rootless jailbreak is not detected; no URL scheme query.",
        ),
        CapabilityDefinition(
            capabilityId = "app_signing_digest",
            version = "1.0.0",
            description = "Computes SHA-256 digest of the app's own signing certificate history.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.ERROR, SignalState.UNSUPPORTED),
            budgetMs = 15L,
            limitations = "Reads signing certificates via PackageManager.GET_SIGNING_CERTIFICATES; requires verification on server against registered app certificate digests.",
        ),
        CapabilityDefinition(
            capabilityId = "installer_source",
            version = "1.0.0",
            description = "Determines the package name of the installer application that installed the current app.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Observes PackageManager installer/install source info. Sideloaded or adb installations report NOT_DETECTED (null package).",
        ),
        CapabilityDefinition(
            capabilityId = "os_version",
            version = "1.0.0",
            description = "Reports the OS version: on Android the SDK integer and release string, on iOS the platform and release.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Reads Build.VERSION values. May be modified on custom ROMs. Android (#827, additive): detail security_patch = Build.VERSION.SECURITY_PATCH, sent only as yyyy-MM-dd and left out when missing, malformed or unreadable (never an ERROR); declared, like the rest, and read by the policy condition osVersion. iOS (D-10e, catalog 1.7.0): ProcessInfo.operatingSystemVersion, detail platform=ios and release=MAJOR.MINOR.PATCH (no sdk_int); the fixture is the Android one. An iOS app running on a Mac reports platform=ios with the host macOS version.",
        ),
        CapabilityDefinition(
            capabilityId = "debugger_attached",
            version = "1.0.0",
            description = "D-05: a JDWP debugger is connected to the app process or the process is waiting for one (Debug.isDebuggerConnected, Debug.waitingForDebugger).",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server: an instrumented process (Frida, LSPosed) can rewrite the value before the installation key signs it. Observes only the Java debugger (JDWP); a native debugger or ptrace (TracerPid) is not seen (D-19). Does not read FLAG_DEBUGGABLE (that is app_debuggable). The SDK reports NOT_DETECTED only when both calls ran and returned false; NOT_DETECTED means not detected in this collection, never a clean environment. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no path, package name, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. budgetMs is provisional outside the reference device (D-05c measured warm p95 0.104 ms there and kept 5).",
        ),
        CapabilityDefinition(
            capabilityId = "app_debuggable",
            version = "1.0.0",
            description = "D-05: the running app has FLAG_DEBUGGABLE set in its ApplicationInfo (debug build, or a release repackaged with the flag on).",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 2L,
            limitations = "Declared by the app, not verified by the server: a hook can return a cleared flag. A repackaged release without the flag is not seen (certificate and installer against the profile are D-13). DETECTED is expected on any debug build. The SDK reports NOT_DETECTED only when ApplicationInfo was read and the flag is off. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no path, package name, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. budgetMs is provisional outside the reference device (D-05c measured warm p95 0.144 ms there and kept 2).",
        ),
        CapabilityDefinition(
            capabilityId = "dev_settings_enabled",
            version = "1.0.0",
            description = "D-05: Settings.Global ADB_ENABLED or DEVELOPMENT_SETTINGS_ENABLED is on (developer options or USB debugging enabled on the device).",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 3L,
            limitations = "Declared by the app, not verified by the server. Describes a device setting, not an attack: many legitimate users (and every developer device) have it on, so it is a context signal, never a deny reason on its own. Wireless debugging is not read separately. The SDK reports NOT_DETECTED only when both settings were read and are off. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no path, package name, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. budgetMs is provisional outside the reference device (D-05c measured warm p95 0.212 ms there and kept 3).",
        ),
        CapabilityDefinition(
            capabilityId = "root_artifacts",
            version = "1.0.0",
            description = "D-05: indicators of root without spawning a process: su and known root-manager paths, Build.TAGS test-keys, Build.TYPE other than user, root-manager packages from a fixed <queries> list, markers in /proc/self/mountinfo.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 11L,
            limitations = "Declared by the app, not verified by the server. Hidden root (Magisk with Zygisk and DenyList, KernelSU, APatch) hides exactly these artifacts and is expected NOT to be detected; a root manager with a randomized package name is not in the fixed <queries> list (never QUERY_ALL_PACKAGES). The package check needs the opt-in artifact br.com.ebees.sentomaru:signals-rasp, which carries the <queries>; without it the check does not run, so the capability is never NOT_DETECTED (UNKNOWN with detail partial=root_package, or DETECTED by another indicator). An app that removes those <queries> in its manifest merge while keeping the artifact reads every package as absent. The SDK reports NOT_DETECTED only when every check ran and found nothing; a check that did not run (access denied, read failed) gives UNKNOWN with detail partial. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no path, package name, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. budgetMs is provisional outside the reference device (D-05c measured warm p95 10.696 ms there and set 11).",
        ),
        CapabilityDefinition(
            capabilityId = "emulator_indicated",
            version = "1.0.0",
            description = "D-05: indicators of an emulator: a reviewed list of Build.* values, QEMU/goldfish device files, absence of basic sensors (SensorManager).",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 10L,
            limitations = "Declared by the app, not verified by the server. An emulator or virtualized image that spoofs OEM Build values, device files and sensors is not detected; some cheap devices lack a sensor and can raise a false indicator. The SDK reports NOT_DETECTED only when every check ran and found nothing; a partial run gives UNKNOWN with detail partial. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no path, package name, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. budgetMs is provisional outside the reference device (D-05c measured warm p95 0.875 ms there and kept 10).",
        ),
        CapabilityDefinition(
            capabilityId = "hook_framework_java",
            version = "1.0.0",
            description = "D-05: Java layer only: Xposed/LSPosed classes loadable by the app class loader, or Xposed/Substrate frames in the stack trace of a controlled exception.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server: the hook it looks for can hide itself or rewrite the result. Does not detect Frida, native hooks, trampolines or /proc/self/maps artifacts (D-19). The SDK reports NOT_DETECTED only when both checks ran and found nothing. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no path, package name, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. budgetMs is provisional outside the reference device (D-05c measured warm p95 1.774 ms there and kept 5).",
        ),
        CapabilityDefinition(
            capabilityId = "app_signer_mismatch",
            version = "1.0.0",
            description = "D-12c (D-13, declared): the SDK compares every SHA-256 digest of the app's signing certificates (apkContentsSigners with several signers, else signingCertificateHistory, the whole rotation lineage) with the list of expected digests the app passes to the SDK; it sends only match or mismatch and the counts, never a digest.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 15L,
            limitations = "Declared by the app, not verified by the server: a repackaged APK whose SDK was patched, or a hook on getPackageInfo (Frida, LSPosed), returns the expected digests and the installation key signs the forged value. The expected list is configuration of the app itself, so it only shows a re-signed APK that kept the original SDK and configuration; the server-verified app_identity_mismatch (D-13a) is the stronger evidence for an enrolled app with hardware attestation. DETECTED (result=mismatch) = at least one digest read is not in the expected list; NOT_DETECTED (result=match) = every digest read is expected; UNKNOWN = no expected list (result=no_reference) or the certificates could not be read (result=unreadable). A key rotation (APK v3) puts the old certificates in the history: list the whole lineage or every rotated install is a mismatch. With Play App Signing the device holds the certificate Google signs with: expect that one. Detail carries result, signers and unexpected (counts) only. Opt-in: never in defaultDetectors(). budgetMs is provisional (not measured on a device yet, D-12d). The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Advisory: no default rule uses it.",
        ),
        CapabilityDefinition(
            capabilityId = "installer_class",
            version = "1.0.0",
            description = "D-12c (D-13, declared): fixed class of the package that installed the app (InstallSourceInfo.installingPackageName, API 30+): play (com.android.vending), none (no installer recorded) or other; initiatingPackageName goes as a second class in detail.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server: a hook can rewrite the answer. A value signal, never NOT_DETECTED: DETECTED = the class was read (detail class=play|none|other and initiator=play|none|other), so a rule reads the class with in/equals on the detail, and a count of DETECTED (the D-05a shadow count, a J-04 report) is how many reads succeeded, never a rate of risk; UNKNOWN (class=unknown) = Android 9 or 10 (no InstallSourceInfo) or the lookup failed. The mapping is provisional until measured on a device: the class an adb install, the system package installer or another store gives is not fixed yet (D-12d). A sideloaded app (an HML build) is expected to read none or other: there the signal only serves measurement. Never a package name in detail (the old installer_source does that and stays frozen). Opt-in: never in defaultDetectors(). budgetMs is provisional (D-12d). The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Advisory: no default rule uses it.",
        ),
        CapabilityDefinition(
            capabilityId = "code_integrity",
            version = "1.0.0",
            description = "D-12c (D-12, declared): the SDK computes, off the main thread, the aggregate of algorithm apk-code-sha256-v1 (the Shield registry contract) over every classes*.dex and lib/<abi>/*.so of the installed APKs (sourceDir and splitSourceDirs) and sends it with the algorithm and the file count; the comparison with the build registry is the server's (D-12c-2).",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 15L,
            limitations = "Declared by the app, not verified by the server: the SDK of a repackaged APK, or a hook on the APK read, returns the expected aggregate, and the installation key signs it. Never asserts the bytes running (dex loaded at run time, JIT, memory: D-19/D-20). The SDK never decides match or mismatch (the reference lives in the server, never in the APK): it always reports UNKNOWN, with detail reason=not_compared plus algorithm, aggregate (lowercase hex64) and files when computed, reason=timeout while the first hash (cold) runs in the background past the wait, reason=partial when an APK or a code entry could not be read (or none, more than 256 files, a repeated path, more than 2 GiB), reason=main_thread when called on the main thread. supportedStates are the states the SDK may declare: a declared DETECTED or NOT_DETECTED is read as UNKNOWN. The server (D-12c-2) then compares an UNKNOWN reason=not_compared observation with the codeDigests registered for the signing certificate and versionCode attested at enrollment (only when build_unregistered is NOT_DETECTED; every ABI variant of that versionCode counts) and sets the state the policy sees: NOT_DETECTED reason=match (the aggregate of one of those builds); DETECTED reason=mismatch (those builds declared lists, every variant of the versionCode has one, no higher version lacks one, the read was complete, and neither they nor another version of the certificate match); UNKNOWN reason=no_reference, other_version, same_version_unreferenced, newer_version_unreferenced, reference_incomplete, no_build_match, reference_pending (the registry read runs in the background, and a mismatch waits for a read started after it was first seen), registry_unavailable (also when the held reference is over 30 min old and its refresh failed) or aggregate_invalid. Known false DETECTED: an app updated to a versionCode that is not registered, before the SDK re-enrolls (D-04b), gives mismatch (the server knows only the enrolled version). The reference is cached per API process (per replica): replicas read the registry independently and may answer differently for one read (one reference_pending while another already matched). A cached match is only safe because build records are insert-only for the API (no UPDATE nor DELETE grant); a build removed by hand by the owner stays matched for up to 10 min. The compared detail keeps only reason, algorithm and files. A split install (base plus split APKs, as from the Play) matches only a build whose list is the union of those APKs. An unsigned NOT_DETECTED is still read as UNKNOWN (H3). The cache lives in the process, keyed by lastUpdateTime and the APK paths and sizes; the cold cost is reported by D-12d. Opt-in: never in defaultDetectors(). budgetMs is provisional (D-12d). The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Advisory: no default rule uses it.",
        ),
        CapabilityDefinition(
            capabilityId = "a11y_risk",
            version = "1.0.0",
            description = "D-24a (consultive, declared): the enabled accessibility services (AccessibilityManager.getEnabledAccessibilityServiceList) against the list of risky packages the app passes to the SDK; it sends only the enum none, listed or unlisted_present, never a service name or hash.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server: a hook on AccessibilityManager returns an empty list and the installation key signs it. result=none (NOT_DETECTED) = no service enabled; result=listed (DETECTED) = at least one enabled service is on the app's list; result=unlisted_present (UNKNOWN) = services are enabled and none is on the list (they are not judged: a screen reader of a user with a disability is the common case, and the name of an assistive service would reveal a disability, so it is never sent, hashed or counted). A legitimate assistive service placed on the list is a false positive; an empty list never gives listed. A malicious service that is not on the list reads as unlisted_present. The list is configuration of the app and is part of the scope of the data sheet approved by the owner on 3/11/2026. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no service, keyboard, package or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors() nor appIntegrityDetectors(): SignalsCollector.deviceThreatDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "overlay",
            version = "1.0.0",
            description = "D-24b (consultive, declared): count of touches that reached a screen the app marked through an obscured window (MotionEvent FLAG_WINDOW_IS_OBSCURED or FLAG_WINDOW_IS_PARTIALLY_OBSCURED), per collection window; sent as result and counts, never a window, title or package name.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 1L,
            limitations = "Declared by the app, not verified by the server. Counts only touches on the screens the app marks (ObscuredTouchMonitor.shared.onTouch(event) in the dispatchTouchEvent of each marked screen); any other screen is never counted (approved scope). One collection window is the time since the previous read, which clears the count. result=obscured (DETECTED, detail obscured and touches) = at least one touch came through an obscured window; result=clear (NOT_DETECTED) = touches arrived and none was obscured; result=no_touches (UNKNOWN) = no touch on a marked screen in the window, so nothing was measured. An overlay that does not set the flag (some accessibility overlays, a window the app itself shows) is not seen, and a flag can be rewritten by a hook; a legitimate floating window (a chat head, a screen filter) gives obscured. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no service, keyboard, package or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors() nor appIntegrityDetectors(): SignalsCollector.deviceThreatDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "ime_untrusted",
            version = "1.0.0",
            description = "D-24c (consultive, declared): the default input method (Settings.Secure.DEFAULT_INPUT_METHOD) against the list of known keyboards the app passes to the SDK; it sends only the enum known or unknown, never the package.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 3L,
            limitations = "Declared by the app, not verified by the server: a hook on the setting returns a known keyboard. result=known (NOT_DETECTED) = the default keyboard is on the app's list; result=unknown (DETECTED) = it is not (weak signal: a third-party keyboard is common and legitimate, so it is evidence only); result=no_reference (UNKNOWN) = the app passed no list; partial=input_method (UNKNOWN) = the setting could not be read or none is set. The package is never sent. A malicious keyboard that is on the list, or one that impersonates a listed package name, is not seen. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no service, keyboard, package or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors() nor appIntegrityDetectors(): SignalsCollector.deviceThreatDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "synthetic_input",
            version = "1.1.0",
            description = "D-24e (consultive, declared): a virtual touch or pointer input device is registered (InputDevice.isVirtual with a touchscreen, mouse, stylus or touchpad source), the trace of input injected by a remote-control tool or a virtualized environment.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server: an injector that creates no virtual device, or a hook on InputDevice, is not seen, and a device with a virtual pointer for a legitimate reason (accessibility tooling, a docking or screen-mirroring feature, an emulator) is a false positive, so it is evidence only. D-27 (1.1.0): the indicator injected_touch comes from touches on screens the app marks (the same call as the overlay signal), where an accessibility-event flag (API 33) or a virtual input device id was seen; no coordinate, pressure, size, time or device name is read or kept, and which of the two marks fired is not sent. A touch on a screen the app does not mark, injection by a device with a real id, or a hook on MotionEvent is not seen, and no marked-screen touch in the window says nothing about touches, never clean. Assistive technology (screen readers, switch access) also produces injected_touch and using it can reveal sensitive data about the person, so it is a false positive by design: evidence only, never a deny reason on its own. The SDK reports NOT_DETECTED only when the devices were enumerated and none is a virtual pointer; a failed enumeration gives UNKNOWN with detail partial. Detail carries the fixed indicator codes virtual_pointer and injected_touch only, never a device name, id or descriptor. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS in the Flutter plugin; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no service, keyboard, package or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors() nor appIntegrityDetectors(): SignalsCollector.deviceThreatDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own. iOS (catalog 1.25.0, w220-19): not declared. 1.24.0 listed ios with no iOS collector; the iOS SDK never sends this id. Outside a jailbreak no other app can inject touches into an iOS app (no accessibility service of a third party, no virtual input device API), so a detector would measure no attack; on a jailbroken device root_indicated and native_instrumentation carry the evidence.",
        ),
        CapabilityDefinition(
            capabilityId = "known_malware",
            version = "1.0.0",
            description = "D-24d (consultive, declared): installed apps visible to the SDK compared, on the device, with the signed list of known Android malware (package and signing-certificate SHA-256 pair) that the app loads into the SDK; it sends only the enum matched or clear, a count and the list version, never a package name or certificate hash.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 8L,
            limitations = "Declared by the app, not verified by the server: a hook on PackageManager, or an app that never loads the list, hides a match, and the installation key signs the answer. Visibility is partial by design: the SDK manifest declares a launcher-intent queries entry only (no QUERY_ALL_PACKAGES), so an installed app that is not visible to the host app is not compared; result=clear (NOT_DETECTED) means no visible app matched, never that the device is clean. A match needs the package name and the signing-certificate digest of the same sample, so a repackaged or re-signed sample is not seen, and the list only holds samples already reported to its source. result=matched (DETECTED, detail matches = number of visible apps that matched, capped at 9, and listVersion) = at least one visible app is on the list; result=clear (NOT_DETECTED, matches=0, listVersion) = none matched; result=no_reference (UNKNOWN) = no valid list is loaded (none given, signature invalid, older than the one loaded, or no unexpired entry), never reported as clear; partial=packages or partial=certificates (UNKNOWN) = the installed apps or a candidate's signing certificates could not be read and nothing matched. Detail carries fixed codes, one count and the list version only, never a package, app or certificate name or hash. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist (iOS; no Android detector at minSdk 28). The SDK is specified to send fixed codes only in detail (no service, keyboard, package or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors() nor appIntegrityDetectors(): SignalsCollector.deviceThreatDetectors(...) with a MalwareListStore. budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "sms_app_untrusted",
            version = "1.0.0",
            description = "#914 (consultive, declared): the default SMS app (Telephony.Sms.getDefaultSmsPackage, no permission), the role a banking trojan takes to read and hide the codes sent by SMS, reduced on the device to a fixed result; never the package name.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 3L,
            limitations = "Declared by the app, not verified by the server: a hook on Telephony or PackageManager returns a system app, and the installation key signs the answer. result=no_telephony (UNSUPPORTED) = the device has no SMS messaging: it declares neither FEATURE_TELEPHONY_MESSAGING (API 33, declared by the vendor partition, which an updated device may lack) nor FEATURE_TELEPHONY; result=no_default (UNKNOWN) = no default SMS app visible to this app: Telephony.Sms.getDefaultSmsPackage answers null when no app holds the role, but also when the holder is not visible to the app (Android 11+), when the app runs in a profile without the SMS role (work, restricted or clone profile) and when the holder lost a component the role requires, so it is never read as no risk; result=listed (DETECTED, detail listVersion) = the default SMS app is on the signed list of known Android malware the app loads into the SDK (the known_malware list) and one of its signing certificates matches the same entry: a package name alone never gives listed, so a repackaged or re-signed sample is not seen; result=system (NOT_DETECTED, the only NOT_DETECTED result) = a system app (FLAG_SYSTEM or FLAG_UPDATED_SYSTEM_APP) that is not listed; result=third_party (UNKNOWN, detail installer = play, none, other or unknown, and reference=none when no valid list is loaded) = any other app: many people choose another SMS app, so it is never DETECTED, and the installer is context only (a trojan can come from a store and a legitimate app from an APK); partial=package (UNKNOWN) = the name was read but the package could not be read (rare: on Android 11+ a holder that is not visible usually gives no_default); partial=certificates (UNKNOWN) = the package is on the list and its certificates could not be read or the read gave none. Visibility: the SDK manifest declares a queries entry for the SENDTO smsto intent, which every app that can be the default SMS app must handle (no permission, no QUERY_ALL_PACKAGES); it also makes visible any other app that handles that intent, such as a messenger that cannot be the default SMS app. The host app inherits that visibility, so known_malware also sees those apps. No state is kept on the device: a change of the default SMS app is seen by the server across evaluations of the same device. A notification listener, the other way to read a code, is not covered. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector (the telephony feature or the default SMS app could not be read), and UNSUPPORTED only where the check does not exist (no SMS messaging; iOS, where no app can read the default SMS app). The SDK is specified to send fixed codes only in detail (no service, keyboard, package or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors() nor appIntegrityDetectors(): SignalsCollector.deviceThreatDetectors(...), which reads the same MalwareListStore as known_malware. budgetMs is provisional (not measured on a device yet). Advisory: weight 0, no default rule uses it; weight as evidence only, never as a deny reason on its own. It does not replace moving the SMS code to a key bound to the device.",
        ),
        CapabilityDefinition(
            capabilityId = "screen_capture",
            version = "1.1.0",
            description = "D-20 (consultive, declared): count of screenshots taken while a screen the app marked was in front (Activity.ScreenCaptureCallback, API 34; on iOS UIApplication.userDidTakeScreenshotNotification; opt-in scope all also counts the other screens apart), per collection window; sent as result and a count, never an image, screen or app name.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 1L,
            limitations = "Declared by the app, not verified by the server. By default (scope marked) counts only the screenshots taken while a screen the app marks is in front (ScreenShield registered Activity.ScreenCaptureCallback, API 34, permission DETECT_SCREEN_CAPTURE); a capture with any other screen in front, a continuous recording, a MediaProjection capture and a photo of the screen with another camera are not seen, and the platform does not say who captured. One collection window is the time since the previous read, which clears the count. result=captured (DETECTED, detail captures capped at 9) = at least one screenshot; result=none (NOT_DETECTED) = a marked screen was registered in the window and no capture came; result=no_screens (UNKNOWN) = no marked screen was in front, so nothing was measured. UNSUPPORTED below API 34, where the platform has no callback. Detail carries the result and a count, never an image, file, screen or app name. ScreenShield also sets FLAG_SECURE and turns the recents snapshot off on the listed screens only; FLAG_SECURE does not stop an external camera, a hook or a memory read. The marking is per Activity window: a window a marked screen opens on its own (Dialog, DialogFragment, BottomSheet, PopupWindow) gets no FLAG_SECURE from ScreenShield, and whether a capture with such a window on top is counted by the callback has not been measured on a device. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist. The SDK is specified to send fixed codes only in detail (no screen, display or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Scope (catalog 1.15.0, capability 1.1.0): the above is the default scope (CaptureScope.MARKED). With ScreenShield(..., captureScope = CaptureScope.ALL), opt-in, the callback is also registered on every visible Activity the app does not mark, and those captures are counted apart in detail captures_other (0..9, present only in this scope); captures keeps counting the marked screens, and result=captured / none considers both kinds (none = at least one screen, marked or not, was registered in the window and no capture came). No screen name is kept, and an unmarked screen still gets no FLAG_SECURE, so the system does not block a capture there. The same limits hold: a continuous recording, a MediaProjection capture, an external camera and a Dialog or PopupWindow window are not seen. Scope ALL observes screens the approved ficha did not cover, so it needs the privacy review of the scope-all ficha (D20_TELA_FICHA.md) before an app turns it on. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors() nor deviceThreatDetectors(): SignalsCollector.screenDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own. iOS (catalog 1.25.0, w220-19): the same detail shape (result, captures capped at 9). The count comes from UIApplication.userDidTakeScreenshotNotification (public, delivered after the screenshot, no image, no permission), kept only while a screen marked with markScreen (ScreenMarkTracker, secure or not) is in front; a screen marked at any point of the window makes result=none possible, no marked screen in the window gives result=no_screens (UNKNOWN). Not seen on iOS: a screenshot while the app is in the background (the notification never comes), a continuous recording or mirroring (that is screen_shared), a photo with another camera, and a screen unmarked between the screenshot and the notification. A secure mark still blanks the window in the image; the count is the same. Off an iPhone or iPad, or without UIKit, UNKNOWN result=no_screens. iOS scope all (catalog 1.26.0, w221-6, opt-in SentomaruClient.screenCaptureScope = .all; the default stays scope marked): a screenshot with no marked screen in front counts apart in captures_other (0..9, present only in this scope), captures keeps counting the marked screens, and result=none also holds when the app was in the foreground at some point of the window (didBecomeActive and willResignActive, or the state read when the scope is set); an unmarked screen still gets no secure layer, so the system does not hide it in the image. As on Android, scope all observes screens the approved ficha did not cover, so it needs the privacy review of the scope-all ficha (D20_TELA_FICHA.md) before an app turns it on. Opt-in on iOS: SignalsCollector.snapshot(screen: true), never in the defaultDetectors() group; the SDK sends no screen or app name. Tested with a notification double and, for scope marked, the real notification posted in the iOS Simulator; not measured with a real screenshot on an iPhone.",
        ),
        CapabilityDefinition(
            capabilityId = "screen_shared",
            version = "1.0.0",
            description = "D-20 (consultive, declared): the screen may be shown or recorded outside the device: a presentation display, another visible display, or (API 35) a screen recording reported by the platform; sent as fixed indicator codes, never a display name, id or creating package.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 3L,
            limitations = "iOS (D-27, catalog 1.12.0): read from UIScreen on the main thread only; secondary_display = more than one screen, screen_recording = a screen reports isCaptured (recording, mirroring or AirPlay); from another thread, or off an iPhone or iPad (simulator, Mac), the state is UNKNOWN (partial), never NOT_DETECTED. iOS gives no per-screen capture callback, so screen_capture stays UNSUPPORTED there. RAT-02 (D-27): a legitimate Android Auto or trusted external monitor connection cannot be told apart from a hostile mirror with certainty on the client: both can show presentation_display or secondary_display, and the car projection is usually a private virtual display that is not listed at all. The client never blocks; treating a reason code as legitimate is a server policy rule per scope, and a car or monitor is a false positive for secondary_display. Declared by the app, not verified by the server. Indicators from public APIs only: presentation_display (a visible display flagged FLAG_PRESENTATION), secondary_display (another visible display that is not the default one: HDMI, Cast or a mirroring feature; a foldable or desktop-mode device can give a false positive) and screen_recording (API 35, WindowManager screen recording callback, permission DETECT_SCREEN_RECORDING, fed by ScreenShield.install). A virtual display created without the public flag (common in MediaProjection sharing) is not enumerated, and the package that created a display is not readable without a hidden API, so it is not sent. Below API 35 screen_recording is never measured: the result is UNKNOWN with detail partial when no display was found, never NOT_DETECTED. NOT_DETECTED only when displays were enumerated and the recording state was read and neither showed anything. Detail carries the fixed codes in indicators (and partial for a check that did not run), never a display name or id. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist. The SDK is specified to send fixed codes only in detail (no screen, display or app name, path, device property or identifier). Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors() nor deviceThreatDetectors(): SignalsCollector.screenDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "location_mock",
            version = "1.0.0",
            description = "F-07 (consultive, declared): the last location fix the app can already read carries the platform's mock-provider flag (Location.isMock, API 31, or isFromMockProvider below); sent as a result code, never a coordinate, provider, accuracy or time.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server. The SDK never requests the location permission and never starts a location request: it reads LocationManager.getLastKnownLocation only when the app already holds ACCESS_FINE_LOCATION or ACCESS_COARSE_LOCATION, and uses the newest fix of the passive, gps and network providers that is at most 10 minutes old (with only the coarse permission the gps provider is not read, since it needs the fine one; a provider that refuses is skipped). result=mock_flagged (DETECTED) = that fix carries the mock flag; result=clean (NOT_DETECTED) = that one fix does not, which says nothing about the position now or about a later fix; result=no_permission (UNKNOWN) = the app does not hold the permission; result=no_fix (UNKNOWN) = no fix, or only a stale one; result=partial (UNKNOWN) = the read failed or the fix did not say its origin. A mock-location app that clears the flag (root, a hook on Location, or a system image that does not set it), a fix from a spoofed Wi-Fi or cell database, and a replay of a real route are not seen. A developer using a mock provider on purpose is a false positive. No coordinate, provider name, accuracy, speed, bearing, altitude, time or address is read into detail or kept; detail carries the result code only. Detail never carries a coordinate or a number. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist. Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors(), deviceThreatDetectors() nor screenDetectors(): SignalsCollector.sessionDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule reads it from the SDK directly; the app declares the result to the Fraud API, so weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "call_active",
            version = "1.0.0",
            description = "F-08 (consultive, declared): the system audio mode says a call is in progress (MODE_IN_CALL, a cellular call) or a communication session is (MODE_IN_COMMUNICATION, a VoIP app); sent as a result code, never a number, contact, duration or app name.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 1L,
            limitations = "iOS (catalog 1.22.0): read from CXCallObserver (CallKit), no permission: result=active (DETECTED) = at least one call the system knows of has not ended; CXCall has no public property telling a cellular call from a VoIP one, so iOS sends active for both and never cellular nor communication. result=none (NOT_DETECTED) = no such call at the moment of the read; result=partial with reason=not_ios_device (UNKNOWN) = CallKit is not available to the build. A VoIP app that does not report its calls to CallKit is not seen. No call UUID, direction, hold state, number or app is read. Opt-in on iOS too: SignalsCollector.snapshot(session: true), never in the default snapshot. Declared by the app, not verified by the server. Reads AudioManager.getMode() only: no telephony permission (READ_PHONE_STATE) is requested or needed, and nothing about the call itself is read. result=cellular (DETECTED) = MODE_IN_CALL; result=communication (DETECTED) = MODE_IN_COMMUNICATION, which any VoIP or conferencing app (including the app's own) sets; result=none (NOT_DETECTED) = normal, ringing or call-screening mode at the moment of the read, which says nothing about a call that started or ended a moment before; result=partial (UNKNOWN) = the read failed or returned a mode the SDK does not know. An app that holds MODIFY_AUDIO_SETTINGS can set the mode without a call (false positive), a call placed over an app that never sets the mode is not seen (false negative), and a hook on AudioManager hides or invents it. An ordinary call during use is a false positive by design. No number, contact, duration, direction or app name is read or kept; detail carries the result code only, never a coordinate or a number. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist. Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors(), deviceThreatDetectors() nor screenDetectors(): SignalsCollector.sessionDetectors(...). budgetMs is provisional (not measured on a device yet). Advisory: no default rule reads it from the SDK directly; the app declares the result to the Fraud API, so weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "native_instrumentation",
            version = "1.0.0",
            description = "D-19 (consultive, declared): signs of dynamic instrumentation in the process itself: a tracer attached, a Frida agent or gadget or a hook framework in the loaded images, Frida threads, a Frida port that answers locally or (iOS) DYLD_INSERT_LIBRARIES set; sent as fixed indicator codes, never a path, name, pid or address.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 25L,
            limitations = "Declared by the app, not verified by the server: whoever instruments the process controls what the process reads. An agent, thread or port renamed, a mapping under another name, or a hook on the reading call returns a clean answer. NOT_DETECTED means only that these checks found nothing in this collection, never that the process is not instrumented. Android (Java over /proc, no NDK, budget 25 ms): tracer_attached (TracerPid greater than zero in /proc/self/status), frida_map and hook_map (mapped file names that carry frida-agent, frida-gadget, xposedbridge, liblspd, lsposed, edxposed or libsubstrate), frida_thread (gum-js-loop, pool-frida) and frida_port (a local connection to 27042 is accepted; needs the INTERNET permission the SDK already requires). iOS (public APIs only): tracer_attached (P_TRACED by sysctl), frida_map and hook_map (names of the images dyld loaded in the process), dyld_insert (the DYLD_INSERT_LIBRARIES environment variable is set) and frida_port. Not seen on either: trampolines in memory already mapped, a preload with a neutral name, emulation, or a framework that hides its own file. tracer_attached is also true under a legitimate debugger. result: DETECTED when at least one indicator appears; UNKNOWN when none appeared and a check did not run (detail partial); NOT_DETECTED only when every check ran. Detail carries the fixed indicator codes and the partial codes only, never a path, thread name, pid, address or image name. The SDK reports UNKNOWN when a known measurement fails, ERROR only for an unexpected exception in the detector, and UNSUPPORTED only where the check does not exist. Server side: the API reads a state outside supportedStates or another major version as UNKNOWN. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors(), deviceThreatDetectors(), screenDetectors() nor sessionDetectors(): SignalsCollector.instrumentationDetectors() (Android) and SignalsCollector.snapshot(instrumentation: true) (iOS). budgetMs is provisional (not measured on a device yet; no false-positive rate and no adversarial row measured). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "native_injection",
            version = "1.0.0",
            description = "Android RASP (consultive, declared): native code that entered the process from a place an installed app or the system does not put it: LD_PRELOAD set, a library mapped from a shell- or app-writable location, or code mapped from an anonymous memfd or a deleted file; sent as fixed indicator codes, never a path or library name. The Android counterpart of the iOS dyld_injection.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 10L,
            limitations = "Declared by the app, not verified by the server and evadable: whoever controls the process controls what /proc/self/maps and the environment show; a library copied into the app's own native library directory, a mapping under a neutral name, or a hook on the read returns a clean answer. NOT_DETECTED means only that these checks found nothing in this collection. Indicators (Java over /proc, no NDK): ld_preload (the LD_PRELOAD variable is set), foreign_lib (a .so mapped from /data/local/tmp, /sdcard, /storage, /mnt or /dev/shm), app_data_lib (a .so mapped from /data/data or /data/user: a dropped library, but also what some SDKs extract there legitimately, so the weakest) and memfd_lib (a mapping from an anonymous memfd other than ART's jit-cache, jit-zygote-cache and doublemapper, or from a deleted .so). native_instrumentation keeps its own Frida and hook-framework indicators; this one does not look at Frida. result: DETECTED when at least one indicator appears; UNKNOWN when none appeared and a check did not run (detail partial); NOT_DETECTED only when every check ran; a maps read cut at its line cap keeps its hits and leaves the misses partial. Detail carries the fixed indicator codes and the partial codes only, never a path or library name. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors(), deviceThreatDetectors(), screenDetectors(), sessionDetectors() nor instrumentationDetectors(): SignalsCollector.injectionDetectors(). budgetMs is provisional (not measured on a device; no false-positive rate and no adversarial row measured). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "boot_integrity",
            version = "1.0.0",
            description = "Android RASP (consultive, declared): what the boot chain and the kernel report about the device, read without a hidden API: the kernel command line says the bootloader is unlocked (verified boot state orange, vbmeta device state unlocked or flash locked 0), says verified boot ended in a custom key or a failure (state yellow or red), or the SELinux enforce file says permissive. Complements root_artifacts: a rooted or modified device usually has an unlocked bootloader, and a permissive SELinux is what many root and instrumentation setups need. Sent as a result plus the fixed indicator codes, never a property value, a boot parameter or a serial.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 5L,
            limitations = "Declared by the app, not verified by the server and evadable: whoever controls the device controls what /proc/cmdline and the SELinux file show, and a module that hides the unlocked state (as some root managers do) returns a clean answer. NOT_DETECTED means only that these checks found nothing in this collection, never that the device is untouched. Indicators (Java reads, no NDK, no hidden API): bootloader_unlocked (androidboot.verifiedbootstate=orange, androidboot.vbmeta.device_state=unlocked or androidboot.flash.locked=0 in /proc/cmdline), boot_state_custom (verifiedbootstate yellow or red: a locked custom ROM is legitimate, so this is the weakest) and selinux_permissive (/sys/fs/selinux/enforce reads 0). An unlocked bootloader is also what developers and enthusiasts do on purpose: a false positive by design for those users. result: DETECTED when at least one indicator appears; UNKNOWN when none appeared and a check did not run (detail partial; a device whose command line carries no boot-state token, or a denied read of either file, is UNKNOWN, never clean); NOT_DETECTED only when every check ran. Detail carries the fixed indicator codes and the partial codes only. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors(), deviceThreatDetectors(), screenDetectors(), sessionDetectors(), instrumentationDetectors() nor injectionDetectors(): SignalsCollector.bootDetectors(). budgetMs is provisional (not measured on a device; no false-positive rate measured; whether untrusted_app may read both files was not checked on any device). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "app_virtualized",
            version = "1.0.0",
            description = "Android RASP (consultive, declared): is the app running inside a virtual container or clone host (the VirtualApp family and parallel-space style apps) instead of as its own installed package. Reads only what the app's own Context reports: the data directory is not the app's own under a normal data root, the code path sits inside a data directory or shared storage, or the package manager has no package with this name or gives it another uid than the running process. Sent as a result plus the fixed indicator codes, never a path, a package name or a uid.",
            source = "client_observed",
            supportedPlatforms = listOf("android"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 3L,
            limitations = "Declared by the app, not verified by the server and evadable: a container that rewrites what the Context reports (ApplicationInfo, PackageManager) returns a clean answer, and the OEM Dual Apps and work profile run as a separate Android user with a normal data directory and uid, so they are NOT detected (a limit, not a feature). NOT_DETECTED means only that these checks found nothing in this collection. Indicators (Context only, no hidden API, no NDK): data_dir_foreign (applicationInfo.dataDir is not exactly a known data root plus this package), source_dir_foreign (applicationInfo.sourceDir starts under /data/data, /data/user, /data/user_de, /storage, /sdcard or /mnt/sdcard: a container keeps the guest APK there) and uid_mismatch (PackageManager.getPackageUid has no package with this name, or returns a uid different from Process.myUid()). A device with an unusual data root (an OEM path outside the known list) is a false positive on data_dir_foreign. result: DETECTED when at least one indicator appears; UNKNOWN when none appeared and a check did not run (detail partial); NOT_DETECTED only when every check ran. Detail carries the fixed indicator codes and the partial codes only. Opt-in: never in defaultDetectors(), raspDetectors(), appIntegrityDetectors(), deviceThreatDetectors(), screenDetectors(), sessionDetectors(), instrumentationDetectors(), injectionDetectors() nor bootDetectors(): SignalsCollector.virtualDetectors(). budgetMs is provisional (not measured on a device; no container was run; no false-positive rate measured). Advisory: no default rule uses it; weight as evidence only, never as a deny reason on its own.",
        ),
        CapabilityDefinition(
            capabilityId = "native_hook_indicated",
            version = "1.0.0",
            description = "G13 Android RASP and w220-19/w221-6 iOS (consultive, heuristic): native instrumentation indicated, never asserted. Android: Frida artifacts in the mapped files, Frida or glib threads, or an inline hook on libc (open, read, connect, ptrace differ from the file on disk). iOS: an unconditional jump out of the system at the entry of the functions the SDK's detectors call, an import of the SDK or of the main executable rebound away from the system, or a Foundation method the detectors use swizzled out of the system. Fixed codes only.",
            source = "client_observed",
            supportedPlatforms = listOf("android", "ios"),
            minSdk = 28,
            supportedStates = listOf(SignalState.DETECTED, SignalState.NOT_DETECTED, SignalState.UNKNOWN, SignalState.UNSUPPORTED, SignalState.ERROR),
            budgetMs = 30L,
            limitations = "Indicated, never certain; declared by the app and evadable (renamed agent or thread, hook elsewhere or past the first 16 bytes, hook on the reads). frida_map (frida-agent, frida-gadget, gum-js-loop, linjector in maps), frida_thread (gum-js-loop, pool-frida), glib_thread (gmain plus gdbus; glib apps have them too), libc_prologue (/proc/self/mem differs from libc.so on disk). A legitimate libc hook is a false positive. UNKNOWN when a read or symbol fails. Opt-in: SignalsCollector.nativeHookDetectors(). Not measured on a device or emulator. Observe only: no rule, template or policy uses it. iOS (catalog 1.25.0, w220-19; 1.26.0, w221-6; opt-in SignalsCollector.snapshot(nativeHook: true)): inline_trampoline = the first 16 bytes of open, stat, access, sysctl, getenv, dlopen, _dyld_get_image_name or fopen (address by dlsym) start with an unconditional jump (B; LDR X16/X17 literal then BR; ADRP plus ADD then BR) to code in no image, or in an image that is neither the function's own nor the system (dyld shared cache, dyld); symbol_rebound (1.26.0: all eight functions) = an import slot of one of the same eight, in the SDK's image or in the main executable (found through the indirect symbol table of the __got, __auth_got and __la_symbol_ptr sections, as fishhook finds it, read-only), holds a pointer that differs from dlsym and lies outside the function's image and the system (a fishhook-style rebinding); the SDK imports six of them on purpose, and open (variadic, never imported by Swift) and stat (an Apple required-reason API, not referenced by the SDK) are checked only where an image imports them; a slot still pointing into its own image (a lazy stub not bound yet) is skipped. objc_swizzle (1.26.0) = the implementation of one of six Foundation methods the detectors go through (-[NSFileManager fileExistsAtPath:], fileExistsAtPath:isDirectory:, -[NSBundle bundlePath], -[NSProcessInfo operatingSystemVersion], isiOSAppOnMac, isMacCatalystApp), read with class_getInstanceMethod and method_getImplementation, lies in no image, or outside the class's image and the system (method swizzling by a tweak). Analytics and crash SDKs swizzle other methods (app delegate, UIViewController, NSURLSession); one that swizzles one of these six is a false positive, not measured in an app with common SDKs. Public APIs only (dlsym, dladdr, vm_read_overwrite, _dyld_shared_cache_contains_path, the Mach-O load commands and symbol tables read in place, the Objective-C runtime); the SDK only reads its own memory, never writes a code page or a pointer. Off an iPhone or iPad UNKNOWN partial=not_ios_device (the simulator runs the Mac's libsystem); a symbol that does not resolve, a read that fails, an import table that cannot be parsed or a method that does not resolve gives UNKNOWN with partial naming the indicator. Not seen on iOS: a hook on dlsym, dladdr, vm_read_overwrite or the Objective-C runtime, a trampoline past the first 16 bytes, a tool that restores the prologue between calls, a rebinding in an image other than the two read, and swizzling of a method outside the list. A sanitizer or profiler that interposes these functions is a false positive. iOS cost: 0.16 ms per warm scan on the arm64 macOS host of swift test (the first scan near 1 ms); not measured on an iPhone, a jailbroken one included. Detail never carries an address, image, class, method or function name.",
        ),
    )
}
