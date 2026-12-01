package br.com.ebees.sentomaru.protect

import com.google.gson.JsonObject
import java.io.File
import java.security.MessageDigest

/**
 * The first real iOS post-build cut (F5 N1, approved by legal on 27/11/2026 as option A): the CLI edits the app's
 * `Info.plist` only, writes an unsigned `.ipa` (`--sign none`, the default and the only mode of this build) and the owner
 * of the signing identity re-signs. It does not change the Bundle ID, the team, the entitlements, the executable, the
 * frameworks or the embedded provisioning profile, copies no library into the app and keeps no certificate, key or profile.
 *
 * The one control of this cut is `device-signals`: it writes [KEY], the list the iOS SDK reads
 * (`SentomaruDeviceSignals.fromBundle`). The list only takes effect in an app that links the SDK and attaches the
 * snapshot itself, and it is decided for the HML only (no production): the CLI cannot tell which environment the app
 * will talk to, so the report says so. Any other control of the profile is refused (`control-not-available`).
 */
object IosProtect {
    const val KEY = "SentomaruDeviceSignals"
    /** The optional iOS signals the key may name, in the SDK's catalog order (a test keeps them equal to `SentomaruDeviceSignals.ids`). */
    val DETECTORS = listOf("native_instrumentation", "binary_integrity", "jailbreak_artifacts", "dyld_injection")
    const val CONTROL = "device-signals"

    class Output(val file: File, val sha256: String, val sizeDeltaBytes: Long, val changes: List<Change>, val plistFormat: String,
        val removedCodeSignature: Int, val detectors: List<String>)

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

    /** Refuses a profile with anything but `device-signals`, before the input is touched. */
    fun resolve(controls: List<ControlSection>): List<String> {
        controls.firstOrNull { it.id != CONTROL }?.let { throw ProtectException(ErrorCode.CONTROL_NOT_AVAILABLE, "${it.id}: not built for an iOS .ipa yet") }
        val section = controls.singleOrNull() ?: throw ProtectException(ErrorCode.PROFILE_FORMAT, "$CONTROL missing")
        return detectors(section)
    }

    fun run(input: File, facts: IpaFacts, detectors: List<String>, outDir: File): Output {
        if (facts.kind != "ipa") throw ProtectException(ErrorCode.USAGE, "only an .ipa can be written; an .xcarchive is read only")
        val appPrefix = "Payload/${facts.appDirectory}/"
        val plistName = appPrefix + "Info.plist"
        val original = java.util.zip.ZipFile(input).use { zip ->
            val entry = zip.getEntry(plistName) ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist missing")
            zip.getInputStream(entry).use { it.readNBytes(8 * 1024 * 1024 + 1) }
        }
        val edited = PlistEdit.addStringList(original, KEY, detectors)
        val output = File(outDir, input.name.removeSuffix(".ipa").removeSuffix(".IPA") + ".protected.ipa")
        if (output.canonicalFile == input.canonicalFile) throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, "--out would overwrite the input")
        val written = IpaWriter.rewrite(input, output, plistName, edited.bytes, appPrefix + "_CodeSignature/")
        val sha = MessageDigest.getInstance("SHA-256").also { d -> output.inputStream().use { s -> val b = ByteArray(65536); while (true) { val r = s.read(b); if (r < 0) break; d.update(b, 0, r) } } }
            .digest().joinToString("") { "%02x".format(it) }
        return Output(output, sha, output.length() - input.length(), listOf(Change("info-plist.key.added", KEY)), edited.format,
            written.removedCodeSignature.size, detectors)
    }
}
