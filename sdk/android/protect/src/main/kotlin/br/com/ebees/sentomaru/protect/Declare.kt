package br.com.ebees.sentomaru.protect

import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.MessageDigest
import java.time.Duration

/**
 * Plano 37, etapa 1: `sentomaru declare` declares the FINAL artifact in the Shield registry of the scope and sends its
 * SBOM, the two calls the lab and the ExampleApp wrote by hand in their workflows (A3):
 *
 *   1. `POST /v1/{org}/{app}/{env}/shield/builds` (RegisterBuildProtectionRequest; 201 new, 200 identical re-send,
 *      409 `build-conflict` for the same version and digest with another declaration);
 *   2. `POST /v1/{org}/{app}/{env}/shield/sboms` with the SBOM bytes (their SHA-256 is the declared `sbomDigest`).
 *
 * The artifact digest and the signer certificate are read from the file (apksig for an APK, the JAR signature of an
 * AAB); `--play-signing-cert-sha256` declares the Play App Signing certificate instead, for an AAB that Google signs.
 * Credential: [CiCredential] (`SENTOMARU_BUILDER_TOKEN`, the credential saved by `ci login`, or the OIDC exchange), address `SENTOMARU_API`.
 * Exit codes are the protect contract's: 2 usage, 3 input, 8 credential/registry.
 *
 * `--source web|backend` (migration 0277): a web or backend scope has no APK, signer or Shield profile. The first call is
 * then `POST .../shield/source-builds` with the git commit (`--commit`, default `GITHUB_SHA`) and the SHA-256 of the file
 * the pipeline ships (`--artifact`, any file: it is hashed, never opened), and the second is the same SBOM call. The
 * declaration is the CI's: nothing here proves the SBOM is complete or that the artifact is what runs.
 */
object Declare {
    private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val HEX = Regex("""\A[0-9a-f]{64}\z""")
    private val SHIELD_PROFILE_ID = Regex("""\A[a-z0-9_-]{3,64}\z""")
    private val SCOPE = Regex("""\A([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})\z""")
    private val COMMIT = Regex("""\A(?:[0-9a-f]{40}|[0-9a-f]{64})\z""")
    private val VALUED = setOf("--scope", "--artifact", "--sbom", "--profile-id", "--build-version", "--version-code",
        "--play-signing-cert-sha256", "--profile-digest", "--protect-report", "--signed-by", "--out", "--source", "--commit")
    /** The options of an app declaration that a source build (web/backend) does not take. */
    private val APP_ONLY = listOf("--profile-id", "--version-code", "--play-signing-cert-sha256", "--profile-digest", "--protect-report", "--signed-by")
    private val default: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER).build()

    const val USAGE = "usage: sentomaru declare --scope ORG/APP/ENV --artifact FILE --sbom FILE --profile-id ID " +
        "[--build-version TEXT] [--version-code N] [--play-signing-cert-sha256 HEX] [--profile-digest HEX] " +
        "[--protect-report FILE] [--signed-by TEXT] [--out FILE]\n" +
        "       sentomaru declare --source web|backend --scope ORG/APP/ENV --artifact FILE --sbom FILE [--commit SHA] " +
        "[--build-version TEXT] [--out FILE]"

    /** What the declaration needs from the artifact. */
    data class Inspected(val kind: String, val sha256: String, val signingCertSha256: String?, val versionCode: Long?)

    /** Test seam: the artifact inspection (apksig / JAR signature in production). */
    internal var inspect: (File) -> Inspected = { file ->
        val a = ArtifactReader.read(file)
        Inspected(a.kind.label, a.sha256, a.signingCertSha256, a.manifest.versionCode)
    }

    /** Test seam: the HTTP client of the two calls. */
    internal var client: HttpClient = default

    fun run(args: List<String>, env: Map<String, String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        if (args == listOf("--help") || args == listOf("-h")) { out(USAGE); return 0 }
        return try {
            val o = parse(args)
            val scope = SCOPE.matchEntire(o.getValue("--scope"))?.destructured?.let { (a, b, c) -> Scope(a, b, c) }
                ?: throw ProtectException(ErrorCode.USAGE, "--scope must be org/app/env")
            if (o["--source"] != null) return source(o, scope, env, out)
            val profileId = o.getValue("--profile-id").takeIf(SHIELD_PROFILE_ID::matches)
                ?: throw ProtectException(ErrorCode.USAGE, "--profile-id must match [a-z0-9_-]{3,64}")
            val artifact = File(o.getValue("--artifact"))
            val sbom = File(o.getValue("--sbom"))
            if (!artifact.isFile) throw ProtectException(ErrorCode.USAGE, "--artifact is not a file")
            if (!sbom.isFile) throw ProtectException(ErrorCode.USAGE, "--sbom is not a file")
            if (sbom.length() > 2L * 1024 * 1024) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "the SBOM is above the 2 MiB of POST /shield/sboms")
            val play = o["--play-signing-cert-sha256"]?.lowercase()?.replace(":", "")
            if (play != null && !HEX.matches(play)) throw ProtectException(ErrorCode.USAGE, "--play-signing-cert-sha256 must be a SHA-256")
            val profileDigest = o["--profile-digest"]?.also { if (!HEX.matches(it)) throw ProtectException(ErrorCode.USAGE, "--profile-digest must be a SHA-256") }
            val versionCodeArg = o["--version-code"]?.let { v -> v.toLongOrNull()?.takeIf { it in 1..Int.MAX_VALUE.toLong() }
                ?: throw ProtectException(ErrorCode.USAGE, "--version-code must be 1..2147483647") }
            val report = o["--protect-report"]?.let { readReport(File(it), scope) }

            val facts = inspect(artifact)
            if (play != null && facts.kind != "aab") throw ProtectException(ErrorCode.USAGE, "--play-signing-cert-sha256 applies to an AAB only")
            val signer = play ?: facts.signingCertSha256
                ?: throw ProtectException(ErrorCode.INPUT_SIGNATURE, "the artifact is not signed: sign it first, or declare the Play certificate")
            val versionCode = versionCodeArg ?: facts.versionCode?.takeIf { it in 1..Int.MAX_VALUE.toLong() }
            val buildVersion = o["--build-version"] ?: versionCode?.toString()
                ?: throw ProtectException(ErrorCode.USAGE, "--build-version (the artifact has no versionCode)")
            if (buildVersion.isEmpty() || buildVersion.length > 128 || buildVersion.any { it.isISOControl() })
                throw ProtectException(ErrorCode.USAGE, "--build-version must be 1..128 characters")
            val sbomBytes = sbom.readBytes()
            val sbomSha = sha256(sbomBytes)
            val signedBy = o["--signed-by"] ?: env["GITHUB_REPOSITORY"]?.let { repo ->
                "github-actions:$repo/" + (env["GITHUB_WORKFLOW_REF"]?.substringAfter("$repo/")?.substringBefore("@") ?: "workflow")
            } ?: "sentomaru-cli"
            if (signedBy.length > 256 || signedBy.any { it.isISOControl() }) throw ProtectException(ErrorCode.USAGE, "--signed-by must be 1..256 characters")

            val provenance = LinkedHashMap<String, Any?>()
            provenance["kind"] = "sentomaru-declare"
            provenance["cli"] = Cli.BUILD
            provenance["artifactKind"] = facts.kind
            provenance["signer"] = if (play != null) "play-app-signing" else "artifact"
            listOf("GITHUB_REPOSITORY" to "repository", "GITHUB_REPOSITORY_ID" to "repositoryId", "GITHUB_WORKFLOW_REF" to "workflowRef",
                "GITHUB_RUN_ID" to "runId", "GITHUB_RUN_ATTEMPT" to "runAttempt", "GITHUB_SHA" to "commit", "GITHUB_REF" to "ref")
                .forEach { (name, key) -> env[name]?.takeIf { v -> v.length <= 512 && v.none { it.isISOControl() } }?.let { provenance[key] = it } }
            report?.let { provenance["protect"] = it }

            val body = LinkedHashMap<String, Any?>()
            body["profileId"] = profileId
            body["buildVersion"] = buildVersion
            body["artifactDigest"] = facts.sha256
            body["signingCertDigest"] = signer
            body["sbomDigest"] = sbomSha
            body["provenanceJson"] = GsonBuilder().disableHtmlEscaping().create().toJson(provenance)
            body["signedBy"] = signedBy
            if (profileDigest != null) body["profileDigest"] = profileDigest
            if (versionCode != null) body["versionCode"] = versionCode

            CiCredential.present(env, scope)
            val api = Registry.address(env["SENTOMARU_API"])
            val token = CiCredential.token(env, api, scope)
            val base = "${api.path.trimEnd('/')}/v1/${scope.organization}/${scope.app}/${scope.environment}/shield"
            val (buildStatus, buildAnswer) = post(api.resolve("$base/builds"), gson.toJson(body).toByteArray(), "application/json", token)
            if (buildStatus != 200 && buildStatus != 201) throw refusal("POST /shield/builds", buildStatus, buildAnswer)
            val (sbomStatus, sbomAnswer) = post(api.resolve("$base/sboms"), sbomBytes, "application/vnd.cyclonedx+json", token)
            if (sbomStatus != 200 && sbomStatus != 201) throw refusal("POST /shield/sboms", sbomStatus, sbomAnswer)

            val result = linkedMapOf<String, Any?>(
                "scope" to scope.toString(), "profileId" to profileId,
                "buildId" to buildAnswer?.get("id")?.takeIf { it.isJsonPrimitive }?.asString,
                "build" to if (buildStatus == 201) "created" else "existing",
                "buildVersion" to buildVersion, "versionCode" to versionCode, "artifactSha256" to facts.sha256,
                "signingCertSha256" to signer, "sbomSha256" to sbomSha, "sbom" to if (sbomStatus == 201) "created" else "existing",
                "profileSha256" to (report?.get("profileSha256")))
            val text = gson.toJson(result)
            o["--out"]?.let { File(it).apply { absoluteFile.parentFile?.mkdirs() }.writeText(text + "\n") }
            out(text)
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
            if (a !in VALUED) throw ProtectException(ErrorCode.USAGE, "unknown argument (see sentomaru declare --help)")
            if (a in values || v == null || v.isEmpty() || v.startsWith("--")) throw ProtectException(ErrorCode.USAGE, "$a needs one value")
            values[a] = v; i += 2
        }
        val source = values["--source"]
        if (source != null) {
            if (source !in setOf("web", "backend")) throw ProtectException(ErrorCode.USAGE, "--source must be web or backend")
            APP_ONLY.firstOrNull { it in values }?.let { throw ProtectException(ErrorCode.USAGE, "$it is for an app build, not --source") }
        } else if ("--commit" in values) throw ProtectException(ErrorCode.USAGE, "--commit goes with --source")
        for (required in listOf("--scope", "--artifact", "--sbom") + if (source == null) listOf("--profile-id") else emptyList())
            if (required !in values) throw ProtectException(ErrorCode.USAGE, "$required is required")
        return values
    }

    /** `--source web|backend`: POST /shield/source-builds (commit + artifact digest), then the SBOM. */
    private fun source(o: Map<String, String>, scope: Scope, env: Map<String, String>, out: (String) -> Unit): Int {
        val kind = o.getValue("--source")
        val commit = (o["--commit"] ?: env["GITHUB_SHA"])?.lowercase()
            ?: throw ProtectException(ErrorCode.USAGE, "--commit (no GITHUB_SHA in the environment)")
        if (!COMMIT.matches(commit)) throw ProtectException(ErrorCode.USAGE, "--commit must be a 40 or 64 character hex commit")
        val artifact = File(o.getValue("--artifact"))
        val sbom = File(o.getValue("--sbom"))
        if (!artifact.isFile) throw ProtectException(ErrorCode.USAGE, "--artifact is not a file")
        if (!sbom.isFile) throw ProtectException(ErrorCode.USAGE, "--sbom is not a file")
        if (sbom.length() > 2L * 1024 * 1024) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "the SBOM is above the 2 MiB of POST /shield/sboms")
        val buildVersion = o["--build-version"]
        if (buildVersion != null && (buildVersion.length > 128 || buildVersion.any { it.isISOControl() }))
            throw ProtectException(ErrorCode.USAGE, "--build-version must be 1..128 characters")
        val artifactSha = MessageDigest.getInstance("SHA-256").also { d ->
            artifact.inputStream().use { s -> val b = ByteArray(65536); while (true) { val r = s.read(b); if (r < 0) break; d.update(b, 0, r) } }
        }.digest().joinToString("") { "%02x".format(it) }
        val sbomBytes = sbom.readBytes()
        val sbomSha = sha256(sbomBytes)
        val provenance = LinkedHashMap<String, Any?>()
        provenance["kind"] = "sentomaru-declare-source"
        provenance["cli"] = Cli.BUILD
        listOf("GITHUB_REPOSITORY" to "repository", "GITHUB_REPOSITORY_ID" to "repositoryId", "GITHUB_WORKFLOW_REF" to "workflowRef",
            "GITHUB_RUN_ID" to "runId", "GITHUB_RUN_ATTEMPT" to "runAttempt", "GITHUB_REF" to "ref")
            .forEach { (name, key) -> env[name]?.takeIf { v -> v.length <= 512 && v.none { it.isISOControl() } }?.let { provenance[key] = it } }
        val body = linkedMapOf<String, Any?>("kind" to kind, "commit" to commit, "artifactDigest" to artifactSha, "sbomDigest" to sbomSha)
        if (buildVersion != null) body["buildVersion"] = buildVersion
        body["provenanceJson"] = GsonBuilder().disableHtmlEscaping().create().toJson(provenance)

        CiCredential.present(env, scope)
        val api = Registry.address(env["SENTOMARU_API"])
        val token = CiCredential.token(env, api, scope)
        val base = "${api.path.trimEnd('/')}/v1/${scope.organization}/${scope.app}/${scope.environment}/shield"
        val (status, answer) = post(api.resolve("$base/source-builds"), gson.toJson(body).toByteArray(), "application/json", token)
        if (status != 200 && status != 201) throw refusal("POST /shield/source-builds", status, answer)
        val (sbomStatus, sbomAnswer) = post(api.resolve("$base/sboms"), sbomBytes, "application/vnd.cyclonedx+json", token)
        if (sbomStatus != 200 && sbomStatus != 201) throw refusal("POST /shield/sboms", sbomStatus, sbomAnswer)
        val result = linkedMapOf<String, Any?>(
            "scope" to scope.toString(), "source" to kind, "commit" to commit,
            "buildId" to answer?.get("id")?.takeIf { it.isJsonPrimitive }?.asString,
            "build" to if (status == 201) "created" else "existing", "buildVersion" to buildVersion,
            "artifactSha256" to artifactSha, "sbomSha256" to sbomSha, "sbom" to if (sbomStatus == 201) "created" else "existing")
        val text = gson.toJson(result)
        o["--out"]?.let { File(it).apply { absoluteFile.parentFile?.mkdirs() }.writeText(text + "\n") }
        out(text)
        return 0
    }

    /**
     * The facts of the protect report that go into the provenance: the run, the protect profile (id and SHA-256, the
     * digest the Action reports) and the protected output. Its scope must be [scope].
     */
    private fun readReport(file: File, scope: Scope): Map<String, Any?> {
        val report = try {
            JsonParser.parseString(file.readText()).asJsonObject
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.USAGE, "--protect-report is not a report")
        }
        val profile = report.get("profile")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: throw ProtectException(ErrorCode.USAGE, "--protect-report has no profile")
        val s = profile.getAsJsonObject("scope")
        val reportScope = listOf("organization", "app", "environment").map { s?.get(it)?.takeIf { e -> e.isJsonPrimitive }?.asString }
        if (reportScope != listOf(scope.organization, scope.app, scope.environment))
            throw ProtectException(ErrorCode.SCOPE_MISMATCH, "the protect report is of another scope")
        fun text(o: JsonObject?, name: String) = o?.get(name)?.takeIf { it.isJsonPrimitive }?.asString
        val output = report.get("output")?.takeIf { it.isJsonObject }?.asJsonObject
        val registration = report.get("registration")?.takeIf { it.isJsonObject }?.asJsonObject
        return linkedMapOf("runId" to text(report, "runId"), "profileId" to text(profile, "id"),
            "profileSha256" to text(profile, "sha256")?.takeIf(HEX::matches),
            "protectedSha256" to text(output, "sha256")?.takeIf(HEX::matches),
            "registration" to text(registration, "status"), "runBuildId" to text(registration, "buildId"),
            "cli" to report.getAsJsonObject("cli")?.let { text(it, "build") })
    }

    private fun refusal(what: String, status: Int, answer: JsonObject?): ProtectException {
        val code = answer?.get("code")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { Regex("""\A[a-z0-9-]{1,48}\z""").matches(it) } ?: "http-$status"
        return when {
            status == 401 -> ProtectException(ErrorCode.CREDENTIAL_MISSING, "$what: credential refused ($code)")
            status == 403 && code.startsWith("module-") -> ProtectException(ErrorCode.ENTITLEMENT_DENIED, "$what: $code")
            status == 403 -> ProtectException(ErrorCode.CREDENTIAL_MISSING, "$what: not a shield-builder credential of this scope ($code)")
            status >= 500 || status == 429 -> ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "$what: $code")
            else -> ProtectException(ErrorCode.REGISTER_FAILED, "$what: $status $code")
        }
    }

    private fun post(uri: URI, body: ByteArray, contentType: String, token: String): Pair<Int, JsonObject?> {
        val request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(60))
            .header("Authorization", "Bearer $token").header("Content-Type", contentType).header("Accept", "application/json")
            .header("User-Agent", "sentomaru-cli/${Cli.BUILD}")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build()
        val response = try {
            client.send(request, HttpResponse.BodyHandlers.ofString())
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "interrupted")
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "API unreachable (${e.javaClass.simpleName})")
        }
        val json = runCatching { JsonParser.parseString(response.body()).takeIf { it.isJsonObject }?.asJsonObject }.getOrNull()
        return response.statusCode() to json
    }

    internal fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
