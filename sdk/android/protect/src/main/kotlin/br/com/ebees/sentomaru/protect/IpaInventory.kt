package br.com.ebees.sentomaru.protect

import java.io.File
import java.util.zip.ZipFile

/** A library or a nested bundle found inside the app of an `.ipa`; the versions are what its own `Info.plist` says. */
data class IpaComponent(
    /** Path inside the `<name>.app` folder, for example `Frameworks/Alamofire.framework`. */
    val path: String,
    /** `framework`, `dylib`, `extension` (`.appex`) or `app` (a nested `.app`: watch app, app clip). */
    val kind: String,
    val name: String,
    val version: String?,
    val build: String?,
    val bundleId: String?,
) {
    val isLibrary get() = kind == "framework" || kind == "dylib"
}

data class IpaContents(
    val facts: IpaFacts,
    val components: List<IpaComponent>,
    /** `_CodeSignature/CodeResources` is in the app folder. Presence only: the signature is not verified. */
    val codeSignaturePresent: Boolean,
    /** Files under `assets/sentomaru/sealed/` of the app folder. Presence only: nothing is decrypted. */
    val sealedAssetsPresent: Boolean,
)

/**
 * What `sbom --platform ios` and `declare --platform ios` read from a finished `.ipa`. Read only: no entry is extracted to
 * disk, and the package is never changed, injected or signed (#881). The archive is hostile input, so on top of
 * [IpaReader] it refuses a symbolic link (or any other special file) entry, an unsafe name, two names that are one path on a
 * case-insensitive disk (macOS, where the client's build runs), zip64 (so at most 65,534 entries), a central directory that two
 * readers would see differently, and nested `Info.plist` files above a size and a total budget.
 */
object IpaInventory {
    private const val MAX_NESTED_PLIST = 1024 * 1024
    private const val MAX_NESTED_TOTAL = 64L * 1024 * 1024
    private const val MAX_NAME = 256
    private val VERSION = Regex("""\A[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}\z""")
    private val BUNDLE_ID = Regex("""\A[A-Za-z0-9][A-Za-z0-9.-]{0,254}\z""")
    private val KINDS = mapOf(".framework" to "framework", ".appex" to "extension", ".app" to "app")

    fun read(file: File): IpaContents {
        if (!file.isFile) throw ProtectException(ErrorCode.USAGE, "the input is not an .ipa file")
        if (file.length() > ArtifactReader.MAX_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "input above 512 MiB")
        return try {
            val names = checkedNames(file)
            val facts = IpaReader.read(file)
            ZipFile(file).use { zip -> contents(zip, names, facts) }
        } catch (e: ProtectException) {
            throw e
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "not a readable IPA")
        } catch (e: StackOverflowError) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "plist nesting too deep")
        }
    }

    /** The entry names, after the checks that `java.util.zip` does not make. */
    private fun checkedNames(file: File): Set<String> {
        val names = LinkedHashSet<String>()
        val folded = HashSet<String>()
        for (e in IpaWriter.entries(file)) {
            if (!ArtifactReader.safeName(e.name)) throw ProtectException(ErrorCode.INPUT_FORMAT, "unsafe entry name")
            // The Unix file type is in the high half of the external attributes: 0 (not set), regular file or directory only.
            when ((e.externalAttributes shr 28).toInt() and 0xF) {
                0x0, 0x8, 0x4 -> Unit
                0xA -> throw ProtectException(ErrorCode.INPUT_FORMAT, "symbolic link inside the IPA")
                else -> throw ProtectException(ErrorCode.INPUT_FORMAT, "special file inside the IPA")
            }
            // `X` and `X/` name the same path once extracted, and so do `X` and `x` on a Mac.
            names.add(e.name)
            if (!folded.add(fold(e.name.removeSuffix("/"))))
                throw ProtectException(ErrorCode.INPUT_FORMAT, "duplicate entry name")
        }
        val seen = ZipFile(file).use { zip -> zip.entries().asSequence().map { it.name }.toHashSet() }
        if (seen != names) throw ProtectException(ErrorCode.INPUT_FORMAT, "ambiguous zip directory")
        return names
    }

    private fun fold(name: String) = name.lowercase(java.util.Locale.ROOT)

    private fun contents(zip: ZipFile, names: Set<String>, facts: IpaFacts): IpaContents {
        val root = "Payload/${facts.appDirectory}/"
        val found = sortedMapOf<String, String>()   // path -> kind, ordered for a stable output
        for (name in names) {
            if (!name.startsWith(root)) continue
            val segments = name.removePrefix(root).split('/')
            for (i in 0 until segments.size - 1) {
                val kind = KINDS.entries.firstOrNull { segments[i].length > it.key.length && segments[i].endsWith(it.key) }?.value ?: continue
                found[segments.subList(0, i + 1).joinToString("/")] = kind
            }
            if (segments.last().length > 6 && segments.last().endsWith(".dylib")) found[segments.joinToString("/")] = "dylib"
            if (found.size > Sbom.MAX_COMPONENTS) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "more than ${Sbom.MAX_COMPONENTS} embedded components")
        }
        // `A.framework/x` and `a.framework/y` are different entries of one folder on a Mac: one component, never two.
        if (found.keys.map(::fold).toSet().size != found.size) throw ProtectException(ErrorCode.INPUT_FORMAT, "duplicate component name")
        var budget = MAX_NESTED_TOTAL
        val components = found.map { (path, kind) ->
            val leaf = path.substringAfterLast('/')
            if (path.length > MAX_NAME * 4 || leaf.length > MAX_NAME || path.any { it.isISOControl() })
                throw ProtectException(ErrorCode.INPUT_FORMAT, "component name too long or with control characters")
            val plist = if (kind == "dylib") null else zip.getEntry("$root$path/Info.plist")?.let { entry ->
                val bytes = zip.getInputStream(entry).use { it.readNBytes(MAX_NESTED_PLIST + 1) }
                if (bytes.size > MAX_NESTED_PLIST) throw ProtectException(ErrorCode.INPUT_FORMAT, "nested Info.plist above 1 MiB")
                budget -= bytes.size
                if (budget < 0) throw ProtectException(ErrorCode.INPUT_FORMAT, "nested Info.plist files above 64 MiB")
                IpaReader.parsePlist(bytes.inputStream())
            }
            fun text(key: String, shape: Regex) = (plist?.get(key) as? String)?.takeIf(shape::matches)
            IpaComponent(path, kind, if (kind == "dylib") leaf else leaf.substringBeforeLast('.'),
                text("CFBundleShortVersionString", VERSION), text("CFBundleVersion", VERSION), text("CFBundleIdentifier", BUNDLE_ID))
        }
        return IpaContents(facts, components, "${root}_CodeSignature/CodeResources" in names,
            names.any { it.startsWith("$root${AssetEncryption.SEALED_DIR.trimEnd('/')}/") && !it.endsWith("/") })
    }

    /** A version of the app's own `Info.plist` when it is a plain version token, otherwise null (never repaired). */
    fun version(value: String?) = value?.takeIf(VERSION::matches)
}
