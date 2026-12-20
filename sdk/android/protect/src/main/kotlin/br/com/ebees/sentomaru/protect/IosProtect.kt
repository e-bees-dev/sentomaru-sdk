package br.com.ebees.sentomaru.protect

import com.google.gson.JsonObject
import java.io.File
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneOffset

/**
 * The iOS post-build cut (F5 N1, approved by legal on 27/11/2026 as option A): the CLI edits the app's
 * `Info.plist` only, writes an unsigned `.ipa` (`--sign none`, the default and the only mode of this build) and the owner
 * of the signing identity re-signs. It does not change the Bundle ID, the team, the entitlements, the executable, the
 * frameworks or the embedded provisioning profile, copies no library into the app and keeps no certificate, key or profile.
 *
 * Supported controls:
 * - `device-signals`: writes [KEY] (`SentomaruDeviceSignals`), read by `SentomaruDeviceSignals.fromBundle`.
 * - `network-pinning` (#816 Fatia 7A): writes `NSAppTransportSecurity > NSPinnedDomains` (Apple ATS; covers URLSession/WKWebView,
 *   not `dart:io` sockets in Flutter apps, which use `SentomaruPins`).
 */
object IosProtect {
    const val KEY = "SentomaruDeviceSignals"
    const val PINNING_KEY = "NSAppTransportSecurity.NSPinnedDomains"
    /** The optional iOS signals the key may name, in the SDK's catalog order (a test keeps them equal to `SentomaruDeviceSignals.ids`). */
    val DETECTORS = listOf("native_instrumentation", "binary_integrity", "jailbreak_artifacts", "dyld_injection")
    const val CONTROL = "device-signals"
    const val PINNING_CONTROL = "network-pinning"
    val SUPPORTED_CONTROLS = setOf(CONTROL, PINNING_CONTROL)

    class Plan(val detectors: List<String>?, val pinning: PinningSection?)

    class Output(val file: File, val sha256: String, val sizeDeltaBytes: Long, val changes: List<Change>, val plistFormat: String,
        val removedCodeSignature: Int, val detectors: List<String>, val pinnedHosts: List<String> = emptyList())

    /** The detectors the profile section names; closed fields, 1 to 4 known ids, no repeat. */
    fun detectors(section: ControlSection): List<String> {
        val f: JsonObject = section.fields
        if (section.version != "1") throw ProtectException(ErrorCode.CONTROL_VERSION_UNSUPPORTED, "$CONTROL v${section.version}")
        if (f.keySet() != setOf("version", "detectors")) throw ProtectException(ErrorCode.PROFILE_FORMAT, "$CONTROL members")
        val array = f.get("detectors").takeIf { it.isJsonArray }?.asJsonArray ?: throw ProtectException(ErrorCode.PROFILE_FORMAT, "$CONTROL.detectors")
        val names = array.map { if (it.isJsonPrimitive && it.asJsonPrimitive.isString) it.asString else null }
        if (names.isEmpty() || names.any { it == null || it !in DETECTORS } || names.toSet().size != names.size)
            throw ProtectException(ErrorCode.PROFILE_FORMAT, "$CONTROL.detectors")
        return DETECTORS.filter { it in names }
    }

    /** Refuses any control outside `device-signals` and `network-pinning`, before the input is touched. */
    fun resolvePlan(controls: List<ControlSection>, today: LocalDate = LocalDate.now(ZoneOffset.UTC)): Plan {
        if (controls.isEmpty()) throw ProtectException(ErrorCode.PROFILE_FORMAT, "no iOS control in profile")
        controls.firstOrNull { it.id !in SUPPORTED_CONTROLS }?.let {
            throw ProtectException(ErrorCode.CONTROL_NOT_AVAILABLE, "${it.id}: not built for an iOS .ipa yet")
        }
        val detSection = controls.firstOrNull { it.id == CONTROL }
        val pinSection = controls.firstOrNull { it.id == PINNING_CONTROL }
        val dets = detSection?.let { detectors(it) }
        val pins = pinSection?.let {
            if (it.version != "1") throw ProtectException(ErrorCode.CONTROL_VERSION_UNSUPPORTED, "$PINNING_CONTROL v${it.version}")
            NetworkPinning.parse(it.fields, today)
        }
        return Plan(dets, pins)
    }

    /** Legacy single-control helper kept for callers expecting `device-signals` only. */
    fun resolve(controls: List<ControlSection>): List<String> =
        resolvePlan(controls).detectors ?: throw ProtectException(ErrorCode.PROFILE_FORMAT, "$CONTROL missing")

    fun run(input: File, facts: IpaFacts, detectors: List<String>, outDir: File): Output =
        run(input, facts, Plan(detectors, null), outDir)

    fun run(input: File, facts: IpaFacts, plan: Plan, outDir: File): Output {
        if (facts.kind != "ipa") throw ProtectException(ErrorCode.USAGE, "only an .ipa can be written; an .xcarchive is read only")
        val appPrefix = "Payload/${facts.appDirectory}/"
        val plistName = appPrefix + "Info.plist"
        var current = java.util.zip.ZipFile(input).use { zip ->
            val entry = zip.getEntry(plistName) ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist missing")
            zip.getInputStream(entry).use { it.readNBytes(8 * 1024 * 1024 + 1) }
        }
        val changes = ArrayList<Change>()
        var format = "xml"
        if (plan.detectors != null) {
            val edited = PlistEdit.addStringList(current, KEY, plan.detectors)
            current = edited.bytes
            format = edited.format
            changes.add(Change("info-plist.key.added", KEY))
        }
        if (plan.pinning != null) {
            val edited = PlistEdit.addPinnedDomains(current, plan.pinning.domains)
            current = edited.bytes
            format = edited.format
            changes.add(Change("info-plist.key.added", PINNING_KEY))
        }
        val output = File(outDir, input.name.removeSuffix(".ipa").removeSuffix(".IPA") + ".protected.ipa")
        if (output.canonicalFile == input.canonicalFile) throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, "--out would overwrite the input")
        val written = IpaWriter.rewrite(input, output, plistName, current, appPrefix + "_CodeSignature/")
        val sha = MessageDigest.getInstance("SHA-256").also { d -> output.inputStream().use { s -> val b = ByteArray(65536); while (true) { val r = s.read(b); if (r < 0) break; d.update(b, 0, r) } } }
            .digest().joinToString("") { "%02x".format(it) }
        return Output(output, sha, output.length() - input.length(), changes, format,
            written.removedCodeSignature.size, plan.detectors ?: emptyList(), plan.pinning?.domains?.map { it.host } ?: emptyList())
    }
}
