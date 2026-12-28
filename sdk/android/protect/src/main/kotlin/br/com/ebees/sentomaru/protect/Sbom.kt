package br.com.ebees.sentomaru.protect

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.net.URLEncoder
import java.nio.file.Files

/**
 * Plano 37, etapa 1 (atrito A4): `sentomaru sbom` writes the CycloneDX SBOM of an Android or Flutter app the same way
 * the lab (`sentomaru-lab-ecommerce`) and the ExampleApp do by hand:
 *
 *  - Android (Maven dependencies of the host module): the CycloneDX Gradle plugin 2.3.1 applied by an init script to
 *    `--module` (default `:app`), `cyclonedxBom` over `--configuration` (default `releaseRuntimeClasspath`), license
 *    text off, written to a private directory. The plugin is resolved by the client's Gradle from the Gradle Plugin
 *    Portal at build time (as in the lab); nothing is added to the CLI. `--gradle-bom FILE` skips Gradle and uses an
 *    SBOM the build already produced (the ExampleApp's `cyclonedxDirectBom`, for example).
 *  - Flutter: the Android SBOM above (under `<project>/android`) plus the pub packages reachable from the main
 *    dependencies of the root (`flutter pub deps --json`, or `--pub-deps FILE`), without dev_dependencies and without
 *    the packages of the Flutter SDK (the engine is already in the Gradle SBOM as io.flutter). A hosted package carries
 *    the SHA-256 of `pubspec.lock`; a git package carries its URL and resolved commit as a `vcs` reference.
 *
 * The result must fit `POST /shield/sboms` (2 MiB, 5000 components): otherwise `input-too-large` (exit 3).
 *
 * G21: `--apk FILE` (an APK, or an AAB through its `base/root/`) reads a finished package instead of a Gradle project. The
 * only dependency metadata a release package keeps are the version markers some libraries ship as Java resources,
 * `META-INF/<group>_<artifact>.version` (AndroidX, Material and others), so the result lists those libraries and nothing
 * else: R8 drops the Maven metadata (`META-INF/maven/` is excluded by the Android Gradle Plugin) and most libraries
 * ship no marker. The SBOM says so in CycloneDX terms (`compositions[0].aggregate = incomplete`) and in a
 * `sentomaru:sbom-source` property, and the CLI prints a notice; a package with no marker is refused (`input-format`).
 *
 * `--platform ios --ipa FILE` (w246): the frameworks, dynamic libraries and nested bundles embedded in a finished `.ipa`,
 * with the versions of their own `Info.plist`. Read only ([IpaInventory]). A component carries no purl: the package does not
 * say where a framework came from, and a guessed purl would be evaluated as if it were known. What the package cannot show
 * is written in the document itself ([IOS_NOT_VISIBLE]); an app with no embedded library is refused (`input-format`).
 */
object Sbom {
    private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val VALUED = setOf("--project", "--out", "--platform", "--gradle-bom", "--pub-deps", "--module", "--configuration", "--apk", "--ipa")
    private val MODULE = Regex("""\A(:[A-Za-z0-9_-]+)+\z""")
    private val CONFIGURATION = Regex("""\A[A-Za-z][A-Za-z0-9]{0,99}\z""")
    private val LOCK_PACKAGE = Regex("""\A {2}([A-Za-z0-9_]+):\z""")
    private val LOCK_FIELD = Regex("""\A {6}(sha256|url|resolved-ref): "?([^"]+)"?\z""")
    const val MAX_BYTES = 2 * 1024 * 1024
    const val MAX_COMPONENTS = 5000
    const val PLUGIN = "org.cyclonedx:cyclonedx-gradle-plugin:2.3.1"

    /** Printed to stderr before Gradle runs: the plugin and its dependencies come from the network on a cold cache. */
    const val NETWORK_NOTICE = "sbom-notice: network-required: Gradle resolves $PLUGIN and its dependencies from the " +
        "Gradle Plugin Portal unless they are already in the Gradle cache; a runner without network " +
        "access fails at this step. To skip the Gradle run, pass --gradle-bom with a CycloneDX SBOM your build already produced."

    const val USAGE = "usage: sentomaru sbom --project DIR --out FILE [--platform android|flutter] [--gradle-bom FILE] " +
        "[--pub-deps FILE] [--module :app] [--configuration releaseRuntimeClasspath]\n" +
        "       sentomaru sbom --apk APK_OR_AAB --out FILE   (partial: only the libraries that ship META-INF/*.version)\n" +
        "       sentomaru sbom --platform ios --ipa IPA --out FILE   (partial: only what is embedded in the package; read only)"

    /** Printed to stderr for `--apk`: the SBOM of a finished package is a lower bound, never the dependency list. */
    const val APK_NOTICE = "sbom-notice: partial: the SBOM of a finished APK or AAB lists only the libraries that ship a " +
        "META-INF/<group>_<artifact>.version marker; every other dependency is absent from it, so a policy gate over it " +
        "can miss a vulnerable dependency. For the full list, generate the SBOM in the Gradle build (sentomaru sbom --project)."
    const val APK_SOURCE = "apk-version-markers"

    /** Printed to stderr for `--ipa`, and written in the SBOM: the list is a lower bound, never the dependency list. */
    const val IPA_NOTICE = "sbom-notice: partial: the SBOM of a finished .ipa lists only the frameworks, dynamic libraries and nested " +
        "bundles embedded in the package; a statically linked dependency is absent from it, and no component is evaluated for " +
        "vulnerabilities. For the full list, generate the SBOM from the lock files of the build (Package.resolved, Podfile.lock)."
    const val IPA_SOURCE = "ipa-embedded-bundles"
    val IOS_NOT_VISIBLE = listOf(
        "statically linked dependencies (Swift packages, static pods and libraries compiled into an executable) are not in this list",
        "resource bundles and the system frameworks of the device are not listed",
        "versions are what each Info.plist says; they may differ from the version of the source package",
        "no component has a package URL: the origin is not in the package, so none is evaluated for vulnerabilities",
    )
    private val MARKER = Regex("""\A(?:base/root/)?META-INF/([a-z][a-z0-9]*(?:\.[a-z0-9]+)+)_([a-z0-9][a-z0-9._-]{0,99})\.version\z""")
    private val MARKER_VERSION = Regex("""\A[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}\z""")
    private const val MAX_MARKER_BYTES = 256

    /** The Gradle init script: applies the plugin to the module named in the environment, output in a private directory. */
    val INIT_SCRIPT = """
        |initscript {
        |    repositories { gradlePluginPortal() }
        |    dependencies { classpath "$PLUGIN" }
        |}
        |allprojects { p ->
        |    if (p.path == System.getenv("SENTOMARU_SBOM_MODULE")) {
        |        p.apply plugin: org.cyclonedx.gradle.CycloneDxPlugin
        |        p.tasks.named("cyclonedxBom").configure { t ->
        |            t.includeConfigs.set([System.getenv("SENTOMARU_SBOM_CONFIGURATION")])
        |            t.includeLicenseText.set(false)
        |            t.destination.set(new File(System.getenv("SENTOMARU_SBOM_DIR")))
        |            t.outputName.set("bom")
        |            t.outputFormat.set("json")
        |        }
        |    }
        |}
        |""".trimMargin()

    /**
     * Test seam: runs [command] in [dir] with [extraEnv] added; returns the exit code and, when [capture], stdout
     * (otherwise the tool's output goes to this process's stderr, so the CI log shows it).
     */
    internal var exec: (command: List<String>, dir: File, extraEnv: Map<String, String>, capture: Boolean) -> Pair<Int, String> =
        { command, dir, extraEnv, capture ->
            val builder = ProcessBuilder(command).directory(dir)
            builder.environment().putAll(extraEnv)
            if (capture) builder.redirectError(ProcessBuilder.Redirect.INHERIT) else builder.redirectOutput(ProcessBuilder.Redirect.INHERIT).redirectError(ProcessBuilder.Redirect.INHERIT)
            builder.redirectInput(ProcessBuilder.Redirect.PIPE)
            val process = builder.start()
            process.outputStream.close()
            val text = if (capture) process.inputStream.readBytes().toString(Charsets.UTF_8) else ""
            process.waitFor() to text
        }

    fun run(args: List<String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        if (args == listOf("--help") || args == listOf("-h")) { out(USAGE); return 0 }
        return try {
            val o = parse(args)
            if ("--apk" in o) return fromApk(o, out, err)
            if ("--ipa" in o) return fromIpa(o, out, err)
            val project = File(o.getValue("--project")).absoluteFile
            if (!project.isDirectory) throw ProtectException(ErrorCode.USAGE, "--project is not a directory")
            val platform = o["--platform"] ?: if (File(project, "pubspec.yaml").isFile) "flutter" else "android"
            if (platform !in setOf("android", "flutter")) throw ProtectException(ErrorCode.USAGE, "--platform must be android, flutter or ios")
            val module = o["--module"] ?: ":app"
            if (!MODULE.matches(module)) throw ProtectException(ErrorCode.USAGE, "--module must be a Gradle path like :app")
            val configuration = o["--configuration"] ?: "releaseRuntimeClasspath"
            if (!CONFIGURATION.matches(configuration)) throw ProtectException(ErrorCode.USAGE, "--configuration is not a configuration name")
            if (platform == "android" && "--pub-deps" in o) throw ProtectException(ErrorCode.USAGE, "--pub-deps applies to --platform flutter")
            val target = File(o.getValue("--out"))

            val maven = o["--gradle-bom"]?.let { readJson(File(it), "--gradle-bom") }
                ?: gradleBom(if (platform == "flutter") File(project, "android") else project, module, configuration, err)
            var pub = 0
            if (platform == "flutter") {
                val deps = o["--pub-deps"]?.let { readJson(File(it), "--pub-deps") } ?: pubDeps(project)
                val lock = File(project, "pubspec.lock").takeIf { it.isFile }?.readText()
                    ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "pubspec.lock missing in --project")
                pub = merge(maven, deps, lockEntries(lock))
            }
            val components = maven.getAsJsonArray("components")?.size() ?: 0
            if (components > MAX_COMPONENTS) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "$components components, above the $MAX_COMPONENTS of POST /shield/sboms")
            val bytes = (gson.toJson(maven) + "\n").toByteArray()
            if (bytes.size > MAX_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "${bytes.size} bytes, above the 2 MiB of POST /shield/sboms")
            target.absoluteFile.parentFile?.mkdirs()
            target.writeBytes(bytes)
            out(gson.toJson(linkedMapOf("sbom" to target.path, "sha256" to Declare.sha256(bytes), "platform" to platform,
                "components" to components, "pub" to pub)))
            0
        } catch (e: ProtectException) {
            err(gson.toJson(mapOf("code" to e.error.code, "detail" to e.detail)))
            e.error.exit
        } catch (e: Exception) {
            err(gson.toJson(mapOf("code" to ErrorCode.INTERNAL.code, "detail" to e.javaClass.simpleName)))
            ErrorCode.INTERNAL.exit
        }
    }

    private fun parse(args: List<String>): Map<String, String> {
        val values = LinkedHashMap<String, String>()
        var i = 0
        while (i < args.size) {
            val a = args[i]; val v = args.getOrNull(i + 1)
            if (a !in VALUED) throw ProtectException(ErrorCode.USAGE, "unknown argument (see sentomaru sbom --help)")
            if (a in values || v == null || v.isEmpty() || v.startsWith("--")) throw ProtectException(ErrorCode.USAGE, "$a needs one value")
            values[a] = v; i += 2
        }
        val ios = values["--platform"] == "ios"
        if ("--ipa" in values && !ios) throw ProtectException(ErrorCode.USAGE, "--ipa goes with --platform ios")
        for (required in if (ios) listOf("--ipa", "--out") else if ("--apk" in values) listOf("--out") else listOf("--project", "--out"))
            if (required !in values) throw ProtectException(ErrorCode.USAGE, "$required is required")
        if (ios) (values.keys - setOf("--platform", "--ipa", "--out")).firstOrNull()?.let {
            throw ProtectException(ErrorCode.USAGE, "--platform ios takes only --ipa and --out (not $it)") }
        val extra = values.keys - setOf("--apk", "--out")
        if ("--apk" in values && extra.isNotEmpty()) throw ProtectException(ErrorCode.USAGE, "--apk takes only --out (not ${extra.first()})")
        return values
    }

    data class ApkScan(val sbom: JsonObject, val components: Int, val skipped: Int)

    /** `--apk`: the partial SBOM of a finished package (see the class comment). */
    private fun fromApk(o: Map<String, String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        val apk = File(o.getValue("--apk"))
        if (!apk.isFile) throw ProtectException(ErrorCode.USAGE, "--apk is not a file")
        val scan = scanApk(apk)
        if (scan.components == 0) throw ProtectException(ErrorCode.INPUT_FORMAT, "no dependency version marker (META-INF/*.version) " +
            "in --apk: the package keeps no dependency metadata; generate the SBOM in the Gradle build (sentomaru sbom --project)")
        err(APK_NOTICE)
        val bytes = (gson.toJson(scan.sbom) + "\n").toByteArray()
        if (bytes.size > MAX_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "${bytes.size} bytes, above the 2 MiB of POST /shield/sboms")
        val target = File(o.getValue("--out"))
        target.absoluteFile.parentFile?.mkdirs()
        target.writeBytes(bytes)
        out(gson.toJson(linkedMapOf("sbom" to target.path, "sha256" to Declare.sha256(bytes), "platform" to "apk",
            "source" to APK_SOURCE, "complete" to false, "components" to scan.components, "skippedMarkers" to scan.skipped)))
        return 0
    }

    /**
     * Reads the version markers of [file] (APK, or AAB through base/root/). A marker whose name does not split into a
     * dotted group and an artifact (`kotlinx_coroutines_core.version`, for example: the group is not recoverable) or whose
     * content is not one short version token is skipped and counted, never guessed.
     */
    fun scanApk(file: File): ApkScan {
        val found = sortedMapOf<String, Pair<String, String>>()   // purl -> (group, artifact), ordered for a stable output
        val versions = HashMap<String, String>()
        var skipped = 0
        try {
            java.util.zip.ZipFile(file).use { zip ->
                for (entry in zip.entries()) {
                    if (entry.isDirectory || !entry.name.endsWith(".version")) continue
                    val inMetaInf = entry.name.startsWith("META-INF/") || entry.name.startsWith("base/root/META-INF/")
                    if (!inMetaInf || entry.name.removePrefix("base/root/").removePrefix("META-INF/").contains('/')) continue
                    val name = MARKER.matchEntire(entry.name)
                    val raw = zip.getInputStream(entry).use { it.readNBytes(MAX_MARKER_BYTES + 1) }
                    val version = raw.toString(Charsets.UTF_8).trim()
                    if (name == null || raw.size > MAX_MARKER_BYTES || !MARKER_VERSION.matches(version)) { skipped++; continue }
                    val (group, artifact) = name.groupValues[1] to name.groupValues[2]
                    val purl = "pkg:maven/$group/$artifact@${URLEncoder.encode(version, Charsets.UTF_8)}"
                    found[purl] = group to artifact
                    versions[purl] = version
                }
            }
        } catch (e: java.util.zip.ZipException) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "--apk is not a ZIP package")
        }
        if (found.size > MAX_COMPONENTS) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "${found.size} components, above the $MAX_COMPONENTS of POST /shield/sboms")
        val components = JsonArray()
        for ((purl, ga) in found) components.add(JsonObject().apply {
            addProperty("type", "library"); addProperty("bom-ref", purl); addProperty("group", ga.first)
            addProperty("name", ga.second); addProperty("version", versions.getValue(purl)); addProperty("purl", purl)
        })
        val sbom = JsonObject().apply {
            addProperty("bomFormat", "CycloneDX"); addProperty("specVersion", "1.6"); addProperty("version", 1)
            add("metadata", JsonObject().apply {
                add("properties", JsonArray().apply { add(JsonObject().apply {
                    addProperty("name", "sentomaru:sbom-source"); addProperty("value", APK_SOURCE) }) })
            })
            add("components", components)
            // CycloneDX: the inventory is known to be incomplete (only the libraries that ship a marker).
            add("compositions", JsonArray().apply { add(JsonObject().apply { addProperty("aggregate", "incomplete") }) })
        }
        return ApkScan(sbom, found.size, skipped)
    }

    /** `--platform ios`: the partial SBOM of a finished `.ipa` (see the class comment). */
    private fun fromIpa(o: Map<String, String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        val ipa = File(o.getValue("--ipa"))
        if (!ipa.isFile) throw ProtectException(ErrorCode.USAGE, "--ipa is not a file")
        val target = File(o.getValue("--out"))
        if (target.canonicalFile == ipa.canonicalFile) throw ProtectException(ErrorCode.USAGE, "--out is the input")
        val contents = IpaInventory.read(ipa)
        if (contents.components.none { it.isLibrary }) throw ProtectException(ErrorCode.INPUT_FORMAT, "no embedded framework or dynamic " +
            "library in --ipa: every dependency is linked statically and the package does not name them; generate the SBOM from the " +
            "lock files of the build (Package.resolved, Podfile.lock)")
        err(IPA_NOTICE)
        val bytes = (gson.toJson(iosSbom(contents)) + "\n").toByteArray()
        if (bytes.size > MAX_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "${bytes.size} bytes, above the 2 MiB of POST /shield/sboms")
        target.absoluteFile.parentFile?.mkdirs()
        target.writeBytes(bytes)
        out(gson.toJson(linkedMapOf("sbom" to target.path, "sha256" to Declare.sha256(bytes), "platform" to "ios",
            "source" to IPA_SOURCE, "complete" to false, "components" to contents.components.size,
            "withoutVersion" to contents.components.count { it.version == null })))
        return 0
    }

    private fun iosSbom(contents: IpaContents): JsonObject {
        fun property(name: String, value: String) = JsonObject().apply { addProperty("name", name); addProperty("value", value) }
        val components = JsonArray()
        for (c in contents.components) components.add(JsonObject().apply {
            addProperty("type", if (c.isLibrary) "library" else "application")
            addProperty("bom-ref", c.path); addProperty("name", c.name)
            c.version?.let { addProperty("version", it) }
            add("properties", JsonArray().apply {
                add(property("sentomaru:ios-kind", c.kind))
                add(property("sentomaru:ios-path", c.path))
                c.bundleId?.let { add(property("sentomaru:ios-bundle-id", it)) }
                c.build?.let { add(property("sentomaru:ios-bundle-version", it)) }
                if (c.version == null) add(property("sentomaru:version", "not in the package"))
            })
        })
        return JsonObject().apply {
            addProperty("bomFormat", "CycloneDX"); addProperty("specVersion", "1.6"); addProperty("version", 1)
            add("metadata", JsonObject().apply {
                add("component", JsonObject().apply {
                    addProperty("type", "application"); addProperty("bom-ref", "app"); addProperty("name", contents.facts.bundleId)
                    IpaInventory.version(contents.facts.shortVersion)?.let { addProperty("version", it) }
                })
                add("properties", JsonArray().apply {
                    add(property("sentomaru:sbom-source", IPA_SOURCE))
                    add(property("sentomaru:artifact-sha256", contents.facts.sha256))
                    add(property("sentomaru:complete", "false"))
                    IOS_NOT_VISIBLE.forEach { add(property("sentomaru:not-visible", it)) }
                })
            })
            add("components", components)
            add("compositions", JsonArray().apply { add(JsonObject().apply { addProperty("aggregate", "incomplete") }) })
        }
    }

    private fun readJson(file: File, name: String): JsonObject = try {
        JsonParser.parseString(file.readText()).asJsonObject
    } catch (e: Exception) {
        throw ProtectException(ErrorCode.INPUT_FORMAT, "$name is not a JSON object")
    }

    /** Runs the plugin through the init script; the output directory and the script are private and removed after. */
    private fun gradleBom(gradleDir: File, module: String, configuration: String, err: (String) -> Unit): JsonObject {
        val wrapper = File(gradleDir, "gradlew")
        if (!wrapper.isFile) throw ProtectException(ErrorCode.USAGE, "no gradlew in ${if (gradleDir.name == "android") "<project>/android" else "--project"}")
        val work = Files.createTempDirectory("sentomaru-sbom-").toFile()
        try {
            val init = File(work, "sbom.init.gradle").apply { writeText(INIT_SCRIPT) }
            val dir = File(work, "out").apply { mkdirs() }
            // The build has no offline mode here: say so before Gradle starts, so a runner without egress fails with the
            // reason on screen (medida de 09/12/2026, atrito F3). Text only; the exit codes do not change.
            err(NETWORK_NOTICE)
            // --rerun: the task inputs are only its options, so an old bom.json would otherwise be kept.
            val (code, _) = exec(listOf(wrapper.path, "--no-daemon", "--init-script", init.path, "$module:cyclonedxBom", "--rerun"), gradleDir,
                mapOf("SENTOMARU_SBOM_MODULE" to module, "SENTOMARU_SBOM_CONFIGURATION" to configuration, "SENTOMARU_SBOM_DIR" to dir.path), false)
            if (code != 0) throw ProtectException(ErrorCode.INPUT_FORMAT, "gradle cyclonedxBom exited $code")
            return readJson(File(dir, "bom.json"), "the Gradle SBOM")
        } finally {
            work.deleteRecursively()
        }
    }

    private fun pubDeps(project: File): JsonObject {
        val (code, text) = exec(listOf("flutter", "pub", "deps", "--json"), project, emptyMap(), true)
        if (code != 0) throw ProtectException(ErrorCode.INPUT_FORMAT, "flutter pub deps exited $code")
        // `flutter` may print a banner before the JSON; the document starts at the first line that opens an object.
        val start = text.lines().indexOfFirst { it.trimStart().startsWith("{") }
        if (start < 0) throw ProtectException(ErrorCode.INPUT_FORMAT, "flutter pub deps printed no JSON")
        return try {
            JsonParser.parseString(text.lines().drop(start).joinToString("\n")).asJsonObject
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "flutter pub deps printed no JSON")
        }
    }

    data class LockEntry(val sha256: String?, val url: String?, val resolvedRef: String?)

    /** name → (sha256, git url, git resolved-ref) of `pubspec.lock` (the pub format is stable; no YAML parser needed). */
    fun lockEntries(lock: String): Map<String, LockEntry> {
        val raw = LinkedHashMap<String, MutableMap<String, String>>()
        var current: String? = null
        for (line in lock.lines()) {
            val head = LOCK_PACKAGE.matchEntire(line)
            if (head != null) {
                current = head.groupValues[1]
                raw[head.groupValues[1]] = HashMap()
                continue
            }
            val field = LOCK_FIELD.matchEntire(line) ?: continue
            current?.let { raw.getValue(it)[field.groupValues[1]] = field.groupValues[2] }
        }
        return raw.mapValues { (_, v) ->
            LockEntry(v["sha256"]?.takeIf { Regex("""\A[0-9a-f]{64}\z""").matches(it) }, v["url"], v["resolved-ref"]?.takeIf { Regex("""\A[0-9a-f]{40}\z""").matches(it) })
        }
    }

    /** Adds the runtime pub packages of [deps] to [sbom]'s components (deduplicated by bom-ref); returns how many. */
    fun merge(sbom: JsonObject, deps: JsonObject, lock: Map<String, LockEntry>): Int {
        val packages = deps.getAsJsonArray("packages")?.mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject }
            ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "pub deps has no packages")
        val byName = packages.associateBy { it.get("name")?.asString ?: "" }
        val root = (deps.get("root")?.asString?.let { byName[it] } ?: packages.firstOrNull { it.get("kind")?.asString == "root" })
            ?.takeIf { it.get("kind")?.asString == "root" } ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "pub deps has no root package")
        val seen = sortedSetOf<String>()
        // D2 (w228): without `directDependencies` this used to start from an empty list and answer "0 pub packages", which the gate then approved
        // without looking at a single Dart package. An empty list is valid (no dependency); a missing field is a format this reader does not know.
        val direct = root.getAsJsonArray("directDependencies")
            ?: throw ProtectException(ErrorCode.INPUT_FORMAT,
                "pub deps has no directDependencies on the root package (a Dart/Flutter that does not write it); update Flutter or pass --pub-deps from a newer one")
        val stack = ArrayDeque(direct.map { it.asString })
        while (stack.isNotEmpty()) {
            val name = stack.removeLast()
            if (name in seen) continue
            val p = byName[name] ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "pub deps misses $name")
            seen += name
            p.getAsJsonArray("dependencies")?.forEach { stack.addLast(it.asString) }
        }
        val components = sbom.getAsJsonArray("components") ?: JsonArray().also { sbom.add("components", it) }
        val refs = components.mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject?.get("bom-ref")?.asString }.toMutableSet()
        var added = 0
        for (name in seen) {
            val p = byName.getValue(name)
            val source = p.get("source")?.asString
            if (source == "sdk") continue
            val version = p.get("version")?.asString ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "pub package $name has no version")
            val purl = "pkg:pub/$name@${URLEncoder.encode(version, Charsets.UTF_8)}"
            if (!refs.add(purl)) continue
            val c = JsonObject()
            c.addProperty("type", "library"); c.addProperty("bom-ref", purl); c.addProperty("name", name)
            c.addProperty("version", version); c.addProperty("purl", purl); c.addProperty("scope", "required")
            val entry = lock[name]
            if (source == "hosted" && entry?.sha256 != null)
                c.add("hashes", JsonArray().apply { add(JsonObject().apply { addProperty("alg", "SHA-256"); addProperty("content", entry.sha256) }) })
            if (source == "git") {
                val ref = entry?.resolvedRef ?: throw ProtectException(ErrorCode.INPUT_FORMAT, "git package $name has no resolved-ref in pubspec.lock")
                c.add("externalReferences", JsonArray().apply { add(JsonObject().apply { addProperty("type", "vcs"); addProperty("url", "${entry.url ?: ""}#$ref") }) })
            }
            components.add(c)
            added++
        }
        return added
    }
}
