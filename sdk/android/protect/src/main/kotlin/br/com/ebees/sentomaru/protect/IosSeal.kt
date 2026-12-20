package br.com.ebees.sentomaru.protect

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonPrimitive
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest

/**
 * #753 (w205): `sentomaru seal-ios`, the iOS producer of the sealed assets format v1, run in the app's build (an Xcode Run
 * Script phase, before Xcode signs the bundle), not on a finished `.ipa`: an `.ipa` would need a re-signature, which the
 * first cut of the iOS post-build leaves to the owner of the signing identity (`IosProtect`), and its nested frameworks
 * (Flutter's `App.framework`) are signed before the app's own phases run.
 *
 * The format is the Android one, byte for byte ([Sealer], the shared vectors): what changes is only where the two bound
 * values come from. The iOS binding (the owner's choice in #753, 15/12/2026; `IOS_BINDING`):
 *  - `package` = the bundle's `CFBundleIdentifier`;
 *  - `versionCode` = the bundle's `CFBundleVersion`, which must be a plain decimal integer (1 to 18 digits). A dotted
 *    build number (`1.2.3`) is refused (`bundle-version-not-integer`), never rewritten.
 * Both are read from the built `Info.plist` of the bundle being sealed (the one Xcode signs), never from arguments, so the
 * reader, which reads the same keys from `Bundle.main`, derives the same key.
 *
 * Layout: the sealed entries go to `<bundle>/assets/sentomaru/sealed/`, so the reader's root is the bundle's resource
 * folder. The plain files are read from `--source` (canonical path `assets/<rest>` is `<source>/<rest>`; with `--flutter`
 * the paths are `pubspec.yaml` keys, canonical `assets/flutter_assets/<key>` and read from `<source>/<key>`). The CLI does
 * not delete anything outside its own folder: a plain copy of a marked file already in the bundle is refused
 * (`original-in-bundle`), because the app's build must not copy it (it is not in Copy Bundle Resources, nor in the
 * `pubspec.yaml` assets).
 *
 * This is data obfuscation, not secrecy (D-14x1), as on Android. Writes nothing to the network, registers nothing.
 */
object IosSeal {
    const val IOS_BINDING = "ios-bundle-id-and-integer-bundle-version-v1"
    const val BUNDLE_VERSION_NOT_INTEGER = "bundle-version-not-integer"
    const val BUNDLE_ID_INVALID = "bundle-id-invalid"
    const val ORIGINAL_IN_BUNDLE = "original-in-bundle"
    const val FLUTTER_PREFIX = "assets/flutter_assets/"
    /** Where Flutter puts a `pubspec.yaml` asset in an iOS app: the plain copy the app's build must not ship. */
    const val FLUTTER_BUNDLE_ASSETS = "Frameworks/App.framework/flutter_assets/"
    private val VERSION = Regex("""\A[0-9]{1,18}\z""")
    private val BUNDLE_ID = Regex("""\A[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\z""")
    private val VALUED = setOf("--bundle", "--info-plist", "--source", "--assets", "--strings")
    private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

    const val USAGE = "usage: sentomaru seal-ios --bundle APP_DIR --source DIR --assets PATH[,PATH...] [--strings PATH] " +
        "[--info-plist FILE] [--flutter] [--json]"

    class Result(val bundleId: String, val versionCode: Long, val entries: Map<String, String>, val bytesIn: Long)

    fun run(args: List<String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        if (args == listOf("--help") || args == listOf("-h")) {
            out(USAGE)
            return 0
        }
        return try {
            val values = HashMap<String, String>()
            var flutter = false
            var json = false
            var i = 0
            while (i < args.size) {
                val a = args[i]
                when {
                    a == "--flutter" && !flutter -> flutter = true
                    a == "--json" && !json -> json = true
                    a in VALUED && a !in values -> {
                        val v = args.getOrNull(i + 1)
                        if (v == null || v.startsWith("--") || v.isEmpty()) throw ProtectException(ErrorCode.USAGE, "$a needs a value")
                        values[a] = v
                        i++
                    }
                    else -> throw ProtectException(ErrorCode.USAGE, if (a in VALUED || a == "--flutter" || a == "--json") "repeated $a" else "unknown argument")
                }
                i++
            }
            val bundle = File(values["--bundle"] ?: throw ProtectException(ErrorCode.USAGE, "--bundle"))
            val source = File(values["--source"] ?: throw ProtectException(ErrorCode.USAGE, "--source"))
            val assets = (values["--assets"] ?: throw ProtectException(ErrorCode.USAGE, "--assets")).split(',')
            val plist = values["--info-plist"]?.let(::File) ?: File(bundle, "Info.plist")
            val result = seal(bundle, plist, source, assets, values["--strings"], flutter, AssetEncryption::secureBytes)
            val report = JsonObject().apply {
                addProperty("binding", IOS_BINDING)
                addProperty("bundleId", result.bundleId)
                addProperty("versionCode", result.versionCode)
                addProperty("files", result.entries.size - 1)
                addProperty("bytesIn", result.bytesIn)
                add("entries", JsonArray().apply { result.entries.forEach { (n, s) -> add(JsonObject().apply { addProperty("name", n); addProperty("sha256", s) }) } })
            }
            out(if (json) gson.toJson(report) else "sealed ${result.entries.size - 1} file(s) for ${result.bundleId} ${result.versionCode} into ${AssetEncryption.SEALED_DIR}")
            0
        } catch (e: ProtectException) {
            err("${e.error.code}: ${e.detail}")
            if (e.error == ErrorCode.USAGE) err(USAGE)
            e.error.exit
        }
    }

    /** The binding of a built `Info.plist`: (`CFBundleIdentifier`, `CFBundleVersion` as an integer). */
    fun binding(plist: File): Pair<String, Long> {
        if (!plist.isFile) throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist missing")
        val root = plist.inputStream().use { IpaReader.parsePlist(it) }
        val id = (root["CFBundleIdentifier"] as? String)?.takeIf { BUNDLE_ID.matches(it) && it.length <= 255 }
            ?: throw ProtectException(ErrorCode.APP_INCOMPATIBLE, BUNDLE_ID_INVALID)
        val version = (root["CFBundleVersion"] as? String)?.takeIf(VERSION::matches)?.toLongOrNull()
            ?: throw ProtectException(ErrorCode.APP_INCOMPATIBLE, BUNDLE_VERSION_NOT_INTEGER)
        return id to version
    }

    /** Seals [assets] (and [strings]) into `<bundle>/assets/sentomaru/sealed/`; [random] is the CLI's SecureRandom or a test's. */
    fun seal(bundle: File, plist: File, source: File, assets: List<String>, strings: String?, flutter: Boolean,
        random: (Int) -> ByteArray): Result {
        if (!bundle.isDirectory) throw ProtectException(ErrorCode.USAGE, "--bundle is not a directory")
        if (!source.isDirectory) throw ProtectException(ErrorCode.USAGE, "--source is not a directory")
        val (bundleId, versionCode) = binding(plist)
        fun canonical(p: String) = if (flutter) FLUTTER_PREFIX + p else p
        val section = JsonObject().apply {
            addProperty("version", "1")
            add("assets", JsonArray().apply { assets.forEach { add(JsonPrimitive(canonical(it))) } })
            if (strings != null) addProperty("strings", canonical(strings))
        }
        val parsed = AssetEncryption.parse(section)
        val sealedDir = File(bundle, AssetEncryption.SEALED_DIR)
        val files = LinkedHashMap<String, ByteArray>()
        try {
            var total = 0L
            for (path in parsed.all) {
                val relative = if (flutter) path.removePrefix(FLUTTER_PREFIX) else path.removePrefix("assets/")
                val inBundle = File(bundle, if (flutter) FLUTTER_BUNDLE_ASSETS + relative else path)
                if (Files.exists(inBundle.toPath(), LinkOption.NOFOLLOW_LINKS))
                    throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "$ORIGINAL_IN_BUNDLE: ${AssetEncryption.sha256(path)}")
                val file = File(source, relative)
                if (!Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS))
                    throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "${AssetEncryption.ASSET_MISSING}: ${AssetEncryption.sha256(path)}")
                if (file.length() > AssetEncryption.MAX_FILE_BYTES) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, AssetEncryption.TOO_LARGE)
                val bytes = file.inputStream().use { it.readNBytes(AssetEncryption.MAX_FILE_BYTES + 1) }
                if (bytes.size > AssetEncryption.MAX_FILE_BYTES) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, AssetEncryption.TOO_LARGE)
                total += bytes.size
                if (total > AssetEncryption.MAX_TOTAL_BYTES) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, AssetEncryption.TOTAL_TOO_LARGE)
                files[path] = bytes
            }
            parsed.strings?.let { AssetEncryption.strings(files.getValue(it)) }
            val sealed = Sealer.seal(bundleId, versionCode, parsed, files, random)
            // A rebuild seals again with a new dek: every old entry goes, so no stale .bin is left under the new header.
            if (sealedDir.exists()) {
                if (!sealedDir.isDirectory || Files.isSymbolicLink(sealedDir.toPath())) throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, AssetEncryption.SEALED_DIR)
                sealedDir.listFiles()?.forEach { f ->
                    if (!f.isFile || !f.name.endsWith(".bin") || !f.delete()) throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, AssetEncryption.SEALED_DIR)
                }
            } else if (!sealedDir.mkdirs()) throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, AssetEncryption.SEALED_DIR)
            val digests = LinkedHashMap<String, String>()
            for ((name, bytes) in sealed.toSortedMap()) {
                File(bundle, name).writeBytes(bytes)
                digests[name] = AssetEncryption.hex(MessageDigest.getInstance("SHA-256").digest(bytes))
            }
            return Result(bundleId, versionCode, digests, total)
        } finally {
            files.values.forEach { it.fill(0) }
        }
    }
}
