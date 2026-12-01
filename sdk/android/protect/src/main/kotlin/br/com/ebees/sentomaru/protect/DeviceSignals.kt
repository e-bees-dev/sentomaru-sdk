package br.com.ebees.sentomaru.protect

import com.google.gson.JsonObject

/**
 * `device-signals` (20/11/2026): the profile names which of the SDK's optional D-05 device
 * signals (`signals-rasp`, catalog 1.3.0) the app collects, and the CLI writes that list as one `meta-data` in the
 * injected runtime's init provider. Like `ui-shield`, it only edits the manifest. It is in `Controls.all` since build 0.6.4
 * (out of the laboratory, 23/11/2026; the build is prepared and not published); no device proof of the whole flow exists yet.
 *
 * What it does NOT do: the runtime injected by `runtime-injection` has no signal collector and no transport, and nothing
 * here collects or sends a signal. The list is read at run time by the SDK when it is linked in the app
 * (`SentomaruDeviceSignals.fromManifest` of `:sdk`), which builds the collector the app then attaches to a request. An
 * app without the SDK gets the list in its manifest and no signal. The signals stay advisory and `client_observed`:
 * they can be forged or evaded, and nothing in the profile makes them a verdict.
 */
object DeviceSignalsControl : Control {
    override val id = "device-signals"
    override val version = "1"
    override val stage = "harden"
    override val order = 60
    override val prerequisites = listOf("runtime-injection")
    override val changeIds = listOf("manifest.meta-data.added")
    override val changesBinary = true

    /** The provider meta-data key the runtime and the SDK read (`SentomaruRuntime.DEVICE_SIGNALS_KEY`; a test keeps them equal). */
    const val KEY = "br.com.ebees.sentomaru.runtime.DEVICE_SIGNALS"

    /** The D-05 capabilities of `SignalsCollector.raspDetectors()`, in catalog order (a test keeps them equal to the contract catalog). */
    val DETECTORS = listOf("debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts", "emulator_indicated", "hook_framework_java")

    private fun read(section: JsonObject): List<String> {
        Controls.fields(section, setOf("version", "detectors"), id)
        val array = section.get("detectors").takeIf { it.isJsonArray }?.asJsonArray ?: throw ProtectException(ErrorCode.PROFILE_FORMAT, "$id.detectors")
        val names = array.map { if (it.isJsonPrimitive && it.asJsonPrimitive.isString) it.asString else null }
        if (names.isEmpty() || names.any { it == null || it !in DETECTORS } || names.toSet().size != names.size)
            throw ProtectException(ErrorCode.PROFILE_FORMAT, "$id.detectors")
        return DETECTORS.filter { it in names }
    }

    override fun validate(section: JsonObject, context: ControlContext) {
        read(section)
    }

    override fun plan(section: JsonObject, artifact: Artifact, context: ControlContext): ControlPlan {
        val detectors = read(section)
        if (!artifact.manifest.hasApplication) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "manifest without <application>")
        context.warn("device-signals-needs-sdk",
            "the list only takes effect in an app that links the Sentomaru SDK and attaches the collected signals itself; the injected runtime collects nothing")
        return ControlPlan(id, version, "planned", listOf(Change("manifest.meta-data.added", id)),
            evidence = mapOf("detectors" to detectors.size.toString(), "applies" to "sdk-collector"))
    }

    override val appliesToApk = true

    override fun applyApk(section: JsonObject, edit: ApkEdit, context: ControlContext): List<Change> =
        ApkInjector.deviceSignals(edit, read(section))

    override fun apply(section: JsonObject, edit: AabEdit, context: ControlContext): List<Change> {
        val (manifest, changes) = AabInjector.deviceSignals(edit.manifest, read(section))
        edit.manifest = manifest
        return changes
    }
}
