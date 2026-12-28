package br.com.ebees.sentomaru.protect

import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.zip.ZipFile
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

/** What `protect --dry-run` reports about an IPA or an `.xcarchive` (G-03g1, F5): names and versions only, no app content. */
data class IpaFacts(
    /** `ipa` or `xcarchive`. */
    val kind: String,
    /** The file's SHA-256; for an `.xcarchive` (a directory) the SHA-256 of the sorted `path\nfile-sha256\n` lines of its regular files. */
    val sha256: String,
    val appDirectory: String,
    val bundleId: String,
    val shortVersion: String?,
    val buildVersion: String?,
    val minimumOsVersion: String?,
    val executable: String?,
    val frameworks: List<String>,
    /** A `Sentomaru*.framework` in `Frameworks/`; an SDK compiled into the app (the Flutter pod) is not seen. */
    val sentomaruFramework: Boolean,
    val hasProvisioningProfile: Boolean,
    /** What the embedded provisioning profile says about identity; null when there is no profile. */
    val provisioning: ProvisioningFacts? = null,
    /** What the app's own `Info.plist` says about App Transport Security. */
    val ats: AtsFacts = AtsFacts(false, null, emptyList(), 0),
)

/** `NSAppTransportSecurity` as written in `Info.plist` (read only; the host names are the app's own configuration, not secrets). */
data class AtsFacts(
    val present: Boolean,
    val allowsArbitraryLoads: Boolean?,
    /** Host names under `NSPinnedDomains`, sorted, at most 50. */
    val pinnedDomains: List<String>,
    val exceptionDomainCount: Int,
)

/**
 * Read from the plist inside `embedded.mobileprovision`. Never the device list or the certificates, and the CMS signature
 * is not verified: these are the profile's own words, not a check of who signed it.
 */
data class ProvisioningFacts(
    val readable: Boolean,
    val applicationIdentifier: String? = null,
    val teamId: String? = null,
    /** `development`, `production` or null when the entitlement is absent (App Attest is not enabled by this profile). */
    val appAttestEnvironment: String? = null,
    val getTaskAllow: Boolean? = null,
    /** `development-or-ad-hoc` (has a device list), `enterprise`, `app-store`, or null if the profile does not say. */
    val distribution: String? = null,
    /** The profile's application identifier is `<team>.<bundleId>` or `<team>.*` for the app's `CFBundleIdentifier`. */
    val matchesBundleId: Boolean? = null,
    /** Names of the entitlements the profile allows (not the app's signed entitlements, which are not read here), sorted. */
    val entitlementKeys: List<String> = emptyList(),
)

/**
 * Reads an IPA or an `.xcarchive` without changing it: the single `<name>.app`, its `Info.plist` (XML or binary), the
 * frameworks it embeds and the identity facts of its provisioning profile. Reading the code signature is not done here.
 */
object IpaReader {
    private const val MAX_PLIST_BYTES = 8 * 1024 * 1024
    private const val MAX_PROFILE_BYTES = 1024 * 1024
    private const val MAX_PLIST_VISITS = 1_000_000
    private const val MAX_PLIST_TEXT = 32L * 1024 * 1024

    private class Layout(val kind: String, val appPattern: Regex, val prefix: String)
    private val IPA = Layout("ipa", Regex("""\APayload/([^/]+\.app)/"""), "Payload/")
    private val ARCHIVE = Layout("xcarchive", Regex("""\AProducts/Applications/([^/]+\.app)/"""), "Products/Applications/")

    fun read(file: File): IpaFacts {
        if (file.isDirectory) return readArchive(file)
        if (file.length() > ArtifactReader.MAX_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "input above 512 MiB")
        val sha = sha256(file)
        try {
            ZipFile(file).use { zip ->
                val names = ArrayList<String>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val name = entries.nextElement().name
                    if (names.size >= ArtifactReader.MAX_ENTRIES) throw ProtectException(ErrorCode.INPUT_FORMAT, "more than ${ArtifactReader.MAX_ENTRIES} entries")
                    checkName(name)
                    names.add(name)
                }
                return facts(IPA, sha, names) { name, max ->
                    val entry = zip.getEntry(name) ?: return@facts null
                    if (entry.size > max) throw ProtectException(ErrorCode.INPUT_FORMAT, "$name above $max bytes")
                    zip.getInputStream(entry).use { it.readNBytes(max + 1) }
                }
            }
        } catch (e: ProtectException) {
            throw e
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "not a readable IPA")
        }
    }

    /** An `.xcarchive` is a directory: symbolic links are refused (a link could point outside it), and so are unsafe names. */
    private fun readArchive(dir: File): IpaFacts {
        if (!dir.name.endsWith(".xcarchive", ignoreCase = true)) throw ProtectException(ErrorCode.INPUT_FORMAT, "a directory input must be an .xcarchive")
        try {
            val root = dir.toPath().toRealPath()
            val names = ArrayList<String>()
            val digest = MessageDigest.getInstance("SHA-256")
            var total = 0L
            val files = ArrayList<Pair<String, File>>()
            java.nio.file.Files.walk(root).use { walk ->
                for (path in walk) {
                    if (path == root) continue
                    if (java.nio.file.Files.isSymbolicLink(path)) throw ProtectException(ErrorCode.INPUT_FORMAT, "symbolic link inside the archive")
                    if (!java.nio.file.Files.isRegularFile(path)) continue
                    val name = root.relativize(path).joinToString("/")
                    checkName(name)
                    if (files.size >= ArtifactReader.MAX_ENTRIES) throw ProtectException(ErrorCode.INPUT_FORMAT, "more than ${ArtifactReader.MAX_ENTRIES} entries")
                    total += path.toFile().length()
                    if (total > ArtifactReader.MAX_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "input above 512 MiB")
                    files.add(name to path.toFile())
                }
            }
            files.sortBy { it.first }
            for ((name, f) in files) { names.add(name); digest.update("$name\n${sha256(f)}\n".toByteArray()) }
            val sha = digest.digest().joinToString("") { "%02x".format(it) }
            val byName = files.toMap()
            return facts(ARCHIVE, sha, names) { name, max ->
                val f = byName[name] ?: return@facts null
                if (f.length() > max) throw ProtectException(ErrorCode.INPUT_FORMAT, "$name above $max bytes")
                f.inputStream().use { it.readNBytes(max + 1) }
            }
        } catch (e: ProtectException) {
            throw e
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "not a readable xcarchive")
        }
    }

    private fun checkName(name: String) {
        if (name.startsWith("/") || name.split('/').any { it == ".." }) throw ProtectException(ErrorCode.INPUT_FORMAT, "unsafe entry name")
    }

    private fun facts(layout: Layout, sha: String, names: List<String>, open: (String, Int) -> ByteArray?): IpaFacts {
        val apps = names.mapNotNull { layout.appPattern.find(it)?.groupValues?.get(1) }.toSortedSet()
        if (apps.size != 1) throw ProtectException(ErrorCode.INPUT_FORMAT, "expected one ${layout.prefix}<name>.app, found ${apps.size}")
        val dir = "${layout.prefix}${apps.first()}/"
        val plistBytes = open(dir + "Info.plist", MAX_PLIST_BYTES) ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist missing")
        val plist = parsePlist(plistBytes.inputStream())
        val bundleId = (plist["CFBundleIdentifier"] as? String)?.takeIf { it.isNotEmpty() }
            ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "CFBundleIdentifier missing")
        val frameworks = names.filter { it.startsWith(dir + "Frameworks/") }
            .mapNotNull { Regex("""\AFrameworks/([^/]+\.framework)/""").find(it.removePrefix(dir))?.groupValues?.get(1) }
            .toSortedSet().toList()
        val profileName = dir + "embedded.mobileprovision"
        val hasProfile = profileName in names
        val provisioning = if (hasProfile) provisioning(open(profileName, MAX_PROFILE_BYTES), bundleId) else null
        return IpaFacts(layout.kind, sha, apps.first(), bundleId, plist["CFBundleShortVersionString"] as? String,
            plist["CFBundleVersion"] as? String, plist["MinimumOSVersion"] as? String, plist["CFBundleExecutable"] as? String,
            frameworks, frameworks.any { it.startsWith("Sentomaru") }, hasProfile, provisioning, ats(plist["NSAppTransportSecurity"]))
    }

    private fun ats(node: Any?): AtsFacts {
        val m = node as? Map<*, *> ?: return AtsFacts(false, null, emptyList(), 0)
        val pinned = (m["NSPinnedDomains"] as? Map<*, *>)?.keys?.filterIsInstance<String>()?.sorted()?.take(50) ?: emptyList()
        val exceptions = (m["NSExceptionDomains"] as? Map<*, *>)?.size ?: 0
        return AtsFacts(true, m["NSAllowsArbitraryLoads"] as? Boolean, pinned, exceptions)
    }

    /** The profile is a CMS envelope around an XML plist: take the plist text and read the identity keys; anything odd is "not readable". */
    internal fun provisioning(bytes: ByteArray?, bundleId: String): ProvisioningFacts {
        val unreadable = ProvisioningFacts(readable = false)
        if (bytes == null || bytes.size > MAX_PROFILE_BYTES) return unreadable
        val text = String(bytes, Charsets.ISO_8859_1)
        val from = text.indexOf("<?xml")
        val to = text.indexOf("</plist>")
        if (from < 0 || to < from) return unreadable
        val map = try { xml(text.substring(from, to + "</plist>".length).toByteArray(Charsets.ISO_8859_1)) as? Map<*, *> } catch (e: Exception) { null }
            ?: return unreadable
        val entitlements = map["Entitlements"] as? Map<*, *>
        val appId = entitlements?.get("application-identifier") as? String
        val team = (entitlements?.get("com.apple.developer.team-identifier") as? String)
            ?: (map["TeamIdentifier"] as? List<*>)?.firstOrNull() as? String
        val distribution = when {
            map["ProvisionsAllDevices"] == true -> "enterprise"
            map["ProvisionedDevices"] is List<*> -> "development-or-ad-hoc"
            map.containsKey("Entitlements") -> "app-store"
            else -> null
        }
        val matches = appId?.let { it.substringAfter('.', "").let { rest -> rest == bundleId || rest == "*" || (rest.endsWith("*") && bundleId.startsWith(rest.dropLast(1))) } }
        return ProvisioningFacts(true, appId, team, entitlements?.get("com.apple.developer.devicecheck.appattest-environment") as? String,
            entitlements?.get("get-task-allow") as? Boolean, distribution, matches,
            entitlements?.keys?.filterIsInstance<String>()?.sorted() ?: emptyList())
    }

    internal fun parsePlist(input: InputStream): Map<String, Any?> {
        val bytes = input.readNBytes(MAX_PLIST_BYTES + 1)
        if (bytes.size > MAX_PLIST_BYTES) throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist above 8 MiB")
        val root = if (bytes.size > 8 && String(bytes, 0, 8, Charsets.ISO_8859_1) == "bplist00") Binary(bytes).root() else xml(bytes)
        @Suppress("UNCHECKED_CAST")
        return root as? Map<String, Any?> ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist is not a dictionary")
    }

    private fun xml(bytes: ByteArray): Any? {
        val factory = DocumentBuilderFactory.newInstance().apply {
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", false)
            setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
            setFeature("http://xml.org/sax/features/external-general-entities", false)
            setFeature("http://xml.org/sax/features/external-parameter-entities", false)
            isXIncludeAware = false
            isExpandEntityReferences = false
        }
        val doc = factory.newDocumentBuilder().apply { setEntityResolver { _, _ -> org.xml.sax.InputSource(java.io.StringReader("")) } }
            .parse(bytes.inputStream())
        val top = doc.documentElement
        if (top.tagName != "plist") throw ProtectException(ErrorCode.INPUT_FORMAT, "Info.plist is not a plist")
        return node(elements(top).firstOrNull() ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "empty plist"), 0)
    }

    private fun elements(e: Element): List<Element> =
        (0 until e.childNodes.length).mapNotNull { e.childNodes.item(it) as? Element }

    private fun node(e: Element, depth: Int): Any? {
        if (depth > 32) throw ProtectException(ErrorCode.INPUT_FORMAT, "plist nesting above 32")
        return when (e.tagName) {
            "dict" -> {
                val kids = elements(e)
                if (kids.size % 2 != 0) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed plist dictionary")
                kids.chunked(2).associate { (k, v) -> k.textContent to node(v, depth + 1) }
            }
            "array" -> elements(e).map { node(it, depth + 1) }
            "string" -> e.textContent
            "integer" -> e.textContent.trim().toLongOrNull()
            "true" -> true
            "false" -> false
            else -> null
        }
    }

    /** Binary property list (`bplist00`): only the object kinds an Info.plist uses; anything else reads as null. */
    private class Binary(private val b: ByteArray) {
        private val buf = ByteBuffer.wrap(b)
        private val offsetSize: Int
        private val refSize: Int
        private val count: Long
        private val top: Long
        private val table: Long
        /** An object may be referenced many times: a small file can expand without bound, so what is built has a budget. */
        private var visits = 0
        private var textBytes = 0L

        init {
            if (b.size < 40) throw ProtectException(ErrorCode.INPUT_FORMAT, "truncated binary plist")
            val t = b.size - 32
            offsetSize = b[t + 6].toInt() and 0xFF
            refSize = b[t + 7].toInt() and 0xFF
            count = buf.getLong(t + 8)
            top = buf.getLong(t + 16)
            table = buf.getLong(t + 24)
            if (offsetSize !in 1..8 || refSize !in 1..8 || count <= 0 || count > b.size || top !in 0 until count ||
                table < 8 || table + count * offsetSize > t) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
        }

        fun root(): Any? = obj(top, 0)

        private fun uint(at: Long, size: Int): Long {
            if (at < 0 || at + size > b.size) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
            var v = 0L
            for (i in 0 until size) v = (v shl 8) or (b[(at + i).toInt()].toLong() and 0xFF)
            return v
        }

        private fun obj(index: Long, depth: Int): Any? {
            if (depth > 32) throw ProtectException(ErrorCode.INPUT_FORMAT, "plist nesting above 32")
            if (index !in 0 until count) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
            if (++visits > MAX_PLIST_VISITS) throw ProtectException(ErrorCode.INPUT_FORMAT, "binary plist expands too much")
            var p = uint(table + index * offsetSize, offsetSize)
            val marker = uint(p, 1).toInt()
            p += 1
            val kind = marker shr 4
            var n = (marker and 0xF).toLong()
            fun length(): Long {
                if (n != 0xFL) return n
                val m = uint(p, 1).toInt()
                if (m shr 4 != 1) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                val size = 1 shl (m and 0xF)
                val v = uint(p + 1, size)
                p += 1 + size
                return v
            }
            return when (kind) {
                0x0 -> when (marker) { 0x08 -> false; 0x09 -> true; else -> null }
                0x1 -> uint(p, 1 shl (marker and 0xF))
                0x5 -> { val len = length(); checkRange(p, len); charge(len); String(b, p.toInt(), len.toInt(), Charsets.US_ASCII) }
                0x6 -> { val len = length(); checkRange(p, len * 2); charge(len * 2); String(b, p.toInt(), (len * 2).toInt(), Charsets.UTF_16BE) }
                0xA -> { val len = length(); checkRange(p, len * refSize); (0 until len).map { obj(uint(p + it * refSize, refSize), depth + 1) } }
                0xD -> {
                    val len = length()
                    checkRange(p, len * refSize * 2)
                    (0 until len).associate { i ->
                        val key = obj(uint(p + i * refSize, refSize), depth + 1) as? String ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                        key to obj(uint(p + (len + i) * refSize, refSize), depth + 1)
                    }
                }
                else -> null
            }
        }

        private fun charge(bytes: Long) {
            textBytes += bytes
            if (textBytes > MAX_PLIST_TEXT) throw ProtectException(ErrorCode.INPUT_FORMAT, "binary plist expands too much")
        }

        private fun checkRange(at: Long, len: Long) {
            if (len < 0 || at + len > b.size) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
        }
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { s -> val buf = ByteArray(65536); while (true) { val r = s.read(buf); if (r < 0) break; digest.update(buf, 0, r) } }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}

/**
 * What a future iOS post-build step would change for a profile, listed and never applied (F5, `--sign none`, `Info.plist`
 * only). Every entry is `applied: false`; nothing is written, signed or registered.
 */
object IosPlan {
    val UNCHANGED = listOf("CFBundleIdentifier", "team identifier", "entitlements", "executable", "Frameworks/", "embedded.mobileprovision")

    fun plan(facts: IpaFacts, controlIds: List<String>): List<Map<String, Any?>> {
        val infoPlist = "${if (facts.kind == "ipa") "Payload" else "Products/Applications"}/${facts.appDirectory}/Info.plist"
        val out = ArrayList<Map<String, Any?>>()
        for (id in controlIds.sorted()) {
            out.add(when (id) {
                "network-pinning" -> mapOf("control" to id, "action" to if (facts.ats.pinnedDomains.isEmpty()) "would-set" else "would-replace",
                    "path" to infoPlist, "key" to "NSAppTransportSecurity.NSPinnedDomains", "existingPinnedDomains" to facts.ats.pinnedDomains,
                    "applied" to false, "proposedReportLines" to listOf("$id-configured", "$id-effect"))
                "device-signals" -> mapOf("control" to id, "action" to "blocked", "reason" to "the reader exists in the iOS SDK (HML only); the CLI edit of Info.plist stays on hold until the legal answer", "applied" to false, "proposedReportLines" to listOf("$id-configured", "$id-effect"))
                else -> mapOf("control" to id, "action" to "not-available-on-ios", "applied" to false)
            })
        }
        if (facts.kind == "ipa" && out.any { it["action"] == "would-set" || it["action"] == "would-replace" })
            out.add(mapOf("action" to "would-remove", "path" to "Payload/${facts.appDirectory}/_CodeSignature", "reason" to "unsigned output; the owner of the signing identity re-signs", "applied" to false))
        return out
    }
}

/**
 * The report block an iOS dry-run emits, with the field names of the Shield protection report (`appliedControls`,
 * `notVerified`) but **not** a protection report: nothing was applied, so `appliedControls` is always empty, and the
 * dry-run itself is declared as a control that was not applied. The texts are fixed (Portuguese, like the report) and never
 * say that anything was signed, changed or protected; a test reads every string of the block.
 */
object IosDryRunReport {
    const val CONTROL_ID = "ios-post-build-dry-run"
    const val COMMERCIAL_LIMIT = "CLI pós-build (Android); iOS por SDK, CLI em desenvolvimento"

    val NOT_VERIFIED: List<Map<String, String>> = listOf(
        mapOf("id" to "ios-no-change", "text" to "o .ipa não foi alterado nem reassinado por esta execução: ela só lê, e não grava artefato"),
        mapOf("id" to "ios-controls-not-applied", "text" to "nenhum controle foi aplicado ao app iOS; a lista iosPlan é só o que uma etapa futura alteraria"),
        mapOf("id" to "ios-code-signature", "text" to "a assinatura de código do app: esta execução não a lê nem a confere, e os direitos listados são os do perfil, não os assinados"),
        mapOf("id" to "ios-installed-app", "text" to "o app instalado no aparelho: essa conferência é do servidor, não deste relatório"),
        mapOf("id" to "ios-app-attest", "text" to "o App Attest do app: a atestação é feita pelo SDK no aparelho e não depende desta execução"),
        mapOf("id" to "ios-reverse-engineering", "text" to "resistência a engenharia reversa ou a adulteração: este relatório não mede nenhuma das duas"),
        mapOf("id" to "ios-sdk-in-app", "text" to "que o SDK está ativo no app: a presença de um framework no pacote não prova que ele é chamado, e um SDK compilado dentro do app não é visto"),
    )

    fun block(): Map<String, Any?> = mapOf(
        "kind" to "ios-dry-run",
        "isProtectionReport" to false,
        "commercialLimit" to COMMERCIAL_LIMIT,
        "appliedControls" to emptyList<Any>(),
        "declaredControls" to listOf(mapOf("id" to CONTROL_ID, "applied" to false,
            "text" to "leitura do pacote e plano do que seria alterado; não aplicado")),
        "notVerified" to NOT_VERIFIED,
    )
}
