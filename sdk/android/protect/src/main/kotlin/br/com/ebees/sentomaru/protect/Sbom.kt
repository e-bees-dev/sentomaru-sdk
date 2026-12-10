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
 */
object Sbom {
    private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val VALUED = setOf("--project", "--out", "--platform", "--gradle-bom", "--pub-deps", "--module", "--configuration")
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
        "[--pub-deps FILE] [--module :app] [--configuration releaseRuntimeClasspath]"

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
            val project = File(o.getValue("--project")).absoluteFile
            if (!project.isDirectory) throw ProtectException(ErrorCode.USAGE, "--project is not a directory")
            val platform = o["--platform"] ?: if (File(project, "pubspec.yaml").isFile) "flutter" else "android"
            if (platform !in setOf("android", "flutter")) throw ProtectException(ErrorCode.USAGE, "--platform must be android or flutter")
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
        for (required in listOf("--project", "--out")) if (required !in values) throw ProtectException(ErrorCode.USAGE, "$required is required")
        return values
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
        val stack = ArrayDeque(root.getAsJsonArray("directDependencies")?.map { it.asString } ?: emptyList())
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
