package br.com.ebees.sentomaru.sdk

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import br.com.ebees.sentomaru.signals.SignalsCollector

/**
 * The `device-signals` section of the `sentomaru protect` profile, read by the app: the CLI writes the list of optional
 * D-05 device signals the profile names as one `meta-data` in the init provider of the injected runtime, and
 * [fromManifest] turns it into the collector the app attaches to a request
 * (`SentomaruOperation(signals = collector.snapshot(context))`).
 *
 * Opt-in on both sides and nothing automatic: a profile without the section, an app not protected by the CLI, a list
 * that is empty or partly invalid and any read failure all answer `null` (no collector, no signal). The SDK does not
 * collect or send anything by itself because of this list. The signals stay advisory and `client_observed`: they can be
 * forged or evaded, and the server treats them as such.
 */
object SentomaruDeviceSignals {
    /** The init provider the CLI declares (`RuntimeInjection.PROVIDER`); the SDK does not link the runtime, so it reads the manifest. */
    const val PROVIDER_CLASS = "br.com.ebees.sentomaru.runtime.InitProvider"
    /** The meta-data key (`DeviceSignalsControl.KEY`, `SentomaruRuntime.DEVICE_SIGNALS_KEY`). */
    const val META_KEY = "br.com.ebees.sentomaru.runtime.DEVICE_SIGNALS"

    /** The optional signals a profile may name, in catalog order (the D-05 capabilities of [SignalsCollector.raspDetectors]). */
    val IDS = listOf("debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts", "emulator_indicated", "hook_framework_java")

    /** The ids the value names, in catalog order; empty unless EVERY entry is a known id and none repeats. */
    fun parse(value: String?): List<String> {
        if (value.isNullOrEmpty() || value.length > 512) return emptyList()
        val parts = value.split(",")
        if (parts.any { it !in IDS } || parts.toSet().size != parts.size) return emptyList()
        return IDS.filter { it in parts }
    }

    /**
     * The collector for [value]: the six default detectors plus the named D-05 ones, with the D-05 deadline; null when
     * the list is empty or invalid. [rasp] is a parameter only so a test can inject its own detectors.
     */
    @JvmOverloads
    fun collectorFor(
        value: String?,
        rasp: List<br.com.ebees.sentomaru.signals.SignalDetector> = SignalsCollector.raspDetectors(),
    ): SignalsCollector? {
        val ids = parse(value)
        if (ids.isEmpty()) return null
        return SignalsCollector(
            detectors = SignalsCollector.defaultDetectors() + rasp.filter { it.capabilityId in ids },
            deadlineMs = SignalsCollector.RASP_DEADLINE_MS,
        )
    }

    /** Reads the provider meta-data of this app and builds the collector; null on any failure or when nothing is declared. Never throws. */
    fun fromManifest(context: Context): SignalsCollector? = try {
        val provider = context.packageManager.getProviderInfo(ComponentName(context.packageName, PROVIDER_CLASS), PackageManager.GET_META_DATA)
        collectorFor(provider?.metaData?.getString(META_KEY))
    } catch (_: Exception) {
        null
    }
}
