package br.com.ebees.sentomaru.protect

import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Plano 37: the CLI side of the one-step Action. `declare` (POST /shield/builds + /shield/sboms), `sbom` (CycloneDX of
 * Gradle + pub), `profile fetch` and the GitHub OIDC exchange of [CiCredential], against a loopback stand-in of the
 * GitHub OIDC endpoint and of the Sentomaru API that records every request. Nothing here talks to HML or production.
 */
class ShieldCiTest {
    @get:Rule val tmp = TemporaryFolder()

    private class Seen(val method: String, val path: String, val query: String?, val authorization: String?, val contentType: String?, val body: ByteArray)

    private lateinit var server: HttpServer
    private val seen = CopyOnWriteArrayList<Seen>()
    private val answers = HashMap<String, Pair<Int, String>>()
    private val answerHeaders = HashMap<String, Map<String, String>>()
    // A JWT-shaped fixture built at run time (header.payload.signature), never a token literal in the source.
    private val jwt = listOf("""{"alg":"none"}""", """{"sub":"repo:fixture"}""", "fixture-signature")
        .joinToString(".") { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it.toByteArray()) }
    private val requestToken = "runner-request-token-fixture"
    private val exchanged = "exchanged-shield-builder-fixture"
    private val signer = "ab".repeat(32)
    private val artifactSha = "cd".repeat(32)

    private val originalInspect = Declare.inspect
    private val originalExec = Sbom.exec

    @Before fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { x -> handle(x) }
        server.start()
        answers["GET /oidc"] = 200 to """{"value":"$jwt"}"""
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged","expiresAt":"2026-12-01T12:00:00Z"}"""
        answers["POST /v1/ebees/ecommerce/hml/shield/builds"] = 201 to """{"id":"7f6c1d2e-0000-4000-8000-000000000001"}"""
        answers["POST /v1/ebees/ecommerce/hml/shield/sboms"] = 201 to "{}"
        Declare.inspect = { f -> Declare.Inspected(if (f.name.endsWith(".aab")) "aab" else "apk", artifactSha, if (f.name.startsWith("unsigned")) null else signer, 42) }
    }

    @After fun stop() {
        server.stop(0)
        Declare.inspect = originalInspect
        Sbom.exec = originalExec
    }

    private fun handle(x: HttpExchange) {
        val body = x.requestBody.readBytes()
        seen += Seen(x.requestMethod, x.requestURI.path, x.requestURI.rawQuery, x.requestHeaders.getFirst("Authorization"),
            x.requestHeaders.getFirst("Content-Type"), body)
        val (status, answer) = answers["${x.requestMethod} ${x.requestURI.path}"] ?: (404 to """{"code":"not-found"}""")
        answerHeaders["${x.requestMethod} ${x.requestURI.path}"]?.forEach { (k, v) -> x.responseHeaders.add(k, v) }
        val bytes = answer.toByteArray()
        x.sendResponseHeaders(status, bytes.size.toLong())
        x.responseBody.use { it.write(bytes) }
    }

    private val api get() = "http://127.0.0.1:${server.address.port}"
    private val oidcEnv get() = mapOf("SENTOMARU_API" to api, "ACTIONS_ID_TOKEN_REQUEST_URL" to "$api/oidc?api-version=2.0",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN" to requestToken, "GITHUB_REPOSITORY" to "e-bees-dev/sentomaru-lab-ecommerce",
        "GITHUB_WORKFLOW_REF" to "e-bees-dev/sentomaru-lab-ecommerce/.github/workflows/build.yml@refs/heads/main", "GITHUB_RUN_ID" to "99",
        // Plano 41: no saved credential of `ci login` here (the default path would be the machine's temporary directory).
        "SENTOMARU_CI_CREDENTIAL_FILE" to tmp.root.resolve("no-saved-credential.json").path)

    private data class Result(val exit: Int, val out: String, val err: String)

    private fun cli(vararg args: String, env: Map<String, String> = oidcEnv): Result {
        val out = StringBuilder(); val err = StringBuilder()
        val exit = Cli.run(args.toList(), env, { out.append(it).append('\n') }, { err.append(it).append('\n') })
        return Result(exit, out.toString(), err.toString())
    }

    private fun file(name: String, text: String = "x") = tmp.newFile(name).apply { writeText(text) }

    private fun declare(artifact: File, vararg extra: String, env: Map<String, String> = oidcEnv) = cli("declare", "--scope", "ebees/ecommerce/hml",
        "--artifact", artifact.path, "--sbom", file("sbom-${seen.size}-${System.nanoTime()}.json", """{"bomFormat":"CycloneDX"}""").path,
        "--profile-id", "android_lab_build", *extra, env = env)

    // ---- OIDC exchange

    @Test fun declareExchangesTheGithubOidcTokenAndNeverPrintsIt() {
        val r = declare(file("app.apk"))
        assertEquals(r.err, 0, r.exit)
        val oidc = seen.first { it.path == "/oidc" }
        assertEquals("bearer $requestToken", oidc.authorization)
        assertTrue(oidc.query!!, oidc.query.endsWith("&audience=sentomaru"))
        val exchange = JsonParser.parseString(String(seen.first { it.path == "/v1/auth/ci/token" }.body)).asJsonObject
        assertEquals(jwt, exchange.get("token").asString)
        assertEquals("ebees/ecommerce/hml", exchange.get("scope").asString)
        assertNull(seen.first { it.path == "/v1/auth/ci/token" }.authorization)
        // The exchanged credential is the one that registers; no secret reaches stdout or stderr.
        assertTrue(seen.filter { it.path.contains("/shield/") }.all { it.authorization == "Bearer $exchanged" })
        for (secret in listOf(jwt, requestToken, exchanged)) assertFalse(secret, (r.out + r.err).contains(secret))
    }

    @Test fun aFixedBuilderTokenWinsAndSkipsOidc() {
        val r = declare(file("app.apk"), env = oidcEnv + ("SENTOMARU_BUILDER_TOKEN" to "fixed-token"))
        assertEquals(r.err, 0, r.exit)
        assertTrue(seen.none { it.path == "/oidc" || it.path == "/v1/auth/ci/token" })
        assertTrue(seen.all { it.authorization == "Bearer fixed-token" })
    }

    @Test fun noCredentialAtAllIsCredentialMissing() {
        val r = declare(file("app.apk"), env = mapOf("SENTOMARU_API" to api))
        assertEquals(8, r.exit)
        assertTrue(r.err, "credential-missing" in r.err && "id-token" in r.err)
        assertTrue(seen.isEmpty())
    }

    @Test fun refusedExchangeIsCredentialMissingAndAScopeRefusalIsScopeMismatch() {
        answers["POST /v1/auth/ci/token"] = 401 to """{"code":"oidc-rule-missing"}"""
        val refused = declare(file("app.apk"))
        assertEquals(8, refused.exit); assertTrue(refused.err, "oidc-rule-missing" in refused.err)
        answers["POST /v1/auth/ci/token"] = 403 to """{"code":"workload-scope"}"""
        val scope = declare(file("app2.apk"))
        assertEquals(4, scope.exit); assertTrue(scope.err, "scope-mismatch" in scope.err)
        answers["POST /v1/auth/ci/token"] = 403 to """{"code":"ci-trust-not-found"}"""   // the server's answer when the repository has no trust
        val untrusted = declare(file("app2b.apk"))
        assertEquals(4, untrusted.exit); assertTrue(untrusted.err, "scope-mismatch" in untrusted.err)
        answers["GET /oidc"] = 200 to """{"value":"not-a-jwt"}"""
        assertEquals(8, declare(file("app3.apk")).exit)
        assertTrue(seen.none { it.path.contains("/shield/") })
    }

    @Test fun theOidcRequestUrlMustBeHttps() {
        val r = declare(file("app.apk"), env = oidcEnv + ("ACTIONS_ID_TOKEN_REQUEST_URL" to "http://example.com/oidc"))
        assertEquals(8, r.exit); assertTrue(r.err, "https" in r.err)
    }

    // ---- declare

    @Test fun declareSendsTheBuildThenTheSbom() {
        val r = declare(file("app.apk"), "--build-version", "1.0.0+42", "--out", tmp.root.resolve("declared.json").path)
        assertEquals(r.err, 0, r.exit)
        val calls = seen.filter { it.path.contains("/shield/") }
        assertEquals(listOf("/v1/ebees/ecommerce/hml/shield/builds", "/v1/ebees/ecommerce/hml/shield/sboms"), calls.map { it.path })
        assertEquals("application/json", calls[0].contentType)
        assertEquals("application/vnd.cyclonedx+json", calls[1].contentType)
        val body = JsonParser.parseString(String(calls[0].body)).asJsonObject
        assertEquals("android_lab_build", body.get("profileId").asString)
        assertEquals("1.0.0+42", body.get("buildVersion").asString)
        assertEquals(artifactSha, body.get("artifactDigest").asString)
        assertEquals(signer, body.get("signingCertDigest").asString)
        assertEquals(Declare.sha256(calls[1].body), body.get("sbomDigest").asString)
        assertEquals(42, body.get("versionCode").asInt)
        assertEquals("github-actions:e-bees-dev/sentomaru-lab-ecommerce/.github/workflows/build.yml", body.get("signedBy").asString)
        val provenance = JsonParser.parseString(body.get("provenanceJson").asString).asJsonObject
        assertEquals("sentomaru-declare", provenance.get("kind").asString)
        assertEquals("99", provenance.get("runId").asString)
        val result = JsonParser.parseString(tmp.root.resolve("declared.json").readText()).asJsonObject
        assertEquals("7f6c1d2e-0000-4000-8000-000000000001", result.get("buildId").asString)
        assertEquals("created", result.get("build").asString)
    }

    @Test fun anIdenticalResendIsAcceptedAndAConflictIsRegisterFailed() {
        answers["POST /v1/ebees/ecommerce/hml/shield/builds"] = 200 to """{"id":"x"}"""
        answers["POST /v1/ebees/ecommerce/hml/shield/sboms"] = 200 to "{}"
        val again = declare(file("app.apk"))
        assertEquals(again.err, 0, again.exit); assertTrue("\"existing\"" in again.out)
        answers["POST /v1/ebees/ecommerce/hml/shield/builds"] = 409 to """{"code":"build-conflict"}"""
        val conflict = declare(file("app2.apk"))
        assertEquals(8, conflict.exit); assertTrue(conflict.err, "register-failed" in conflict.err && "build-conflict" in conflict.err)
        assertEquals(1, seen.count { it.path.endsWith("/sboms") }) // no SBOM after a refused build
    }

    @Test fun anUnsignedArtifactNeedsSigningOrThePlayCertificate() {
        val apk = declare(file("unsigned.apk"))
        assertEquals(3, apk.exit); assertTrue(apk.err, "input-signature" in apk.err)
        val play = "ef".repeat(32)
        val aab = declare(file("unsigned.aab"), "--play-signing-cert-sha256", play.chunked(2).joinToString(":").uppercase())
        assertEquals(aab.err, 0, aab.exit)
        val body = JsonParser.parseString(String(seen.first { it.path.endsWith("/builds") }.body)).asJsonObject
        assertEquals(play, body.get("signingCertDigest").asString)
        assertEquals(2, declare(file("signed.apk"), "--play-signing-cert-sha256", play).exit) // Play signing is for an AAB
    }

    @Test fun theProtectReportMustBeOfTheSameScopeAndGoesIntoTheProvenance() {
        fun report(env: String) = file("report-$env.json", """{"runId":"r-1","cli":{"build":"0.6.4"},
            "profile":{"id":"loja-aurora","sha256":"${"12".repeat(32)}","scope":{"organization":"ebees","app":"ecommerce","environment":"$env"}},
            "output":{"sha256":"${"34".repeat(32)}"},"registration":{"status":"registered","buildId":"r-1"}}""")
        val other = declare(file("a.apk"), "--protect-report", report("prod").path)
        assertEquals(4, other.exit); assertTrue(other.err, "scope-mismatch" in other.err)
        val ok = declare(file("b.apk"), "--protect-report", report("hml").path)
        assertEquals(ok.err, 0, ok.exit)
        val provenance = JsonParser.parseString(JsonParser.parseString(String(seen.first { it.path.endsWith("/builds") }.body))
            .asJsonObject.get("provenanceJson").asString).asJsonObject.getAsJsonObject("protect")
        assertEquals("12".repeat(32), provenance.get("profileSha256").asString)
        assertEquals("34".repeat(32), provenance.get("protectedSha256").asString)
        assertTrue(ok.out, "\"profileSha256\": \"${"12".repeat(32)}\"" in ok.out)
    }

    @Test fun declareUsage() {
        assertEquals(0, cli("declare", "--help").exit)
        assertEquals(2, cli("declare", "--scope", "ebees/ecommerce/hml").exit)
        assertEquals(2, declare(file("a.apk"), "--bogus", "x").exit)
        assertEquals(2, cli("declare", "--scope", "Bad/Scope", "--artifact", file("c.apk").path, "--sbom", file("s.json").path, "--profile-id", "abc").exit)
        assertEquals(2, cli("declare", "--scope", "ebees/ecommerce/hml", "--artifact", file("d.apk").path, "--sbom", file("s2.json").path, "--profile-id", "A!").exit)
        assertTrue(seen.isEmpty())
    }

    // ---- declare --source (web/backend, migration 0277)

    private val commit = "0123456789abcdef".repeat(2) + "01234567"

    private fun declareSource(kind: String, artifact: File, vararg extra: String, env: Map<String, String> = oidcEnv + ("GITHUB_SHA" to commit)) =
        cli("declare", "--source", kind, "--scope", "ebees/ecommerce/hml", "--artifact", artifact.path,
            "--sbom", file("web-sbom-${System.nanoTime()}.json", """{"bomFormat":"CycloneDX","specVersion":"1.6"}""").path, *extra, env = env)

    @Test fun aWebSourceBuildIsDeclaredByCommitAndArtifactDigestThenTheSbomGoes() {
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds"] = 201 to """{"id":"8a6c1d2e-0000-4000-8000-000000000002"}"""
        val bundle = file("dist.tar.gz", "front-end bundle bytes")
        val r = declareSource("web", bundle, "--build-version", "2026.12.1", "--out", tmp.root.resolve("source.json").path)
        assertEquals(r.err, 0, r.exit)
        val calls = seen.filter { it.path.contains("/shield/") }
        assertEquals(listOf("/v1/ebees/ecommerce/hml/shield/source-builds", "/v1/ebees/ecommerce/hml/shield/sboms"), calls.map { it.path })
        assertTrue(calls.all { it.authorization == "Bearer $exchanged" })
        val body = JsonParser.parseString(String(calls[0].body)).asJsonObject
        assertEquals(setOf("kind", "commit", "artifactDigest", "sbomDigest", "buildVersion", "provenanceJson"), body.keySet())
        assertEquals("web", body.get("kind").asString)
        assertEquals(commit, body.get("commit").asString)
        assertEquals(Declare.sha256(bundle.readBytes()), body.get("artifactDigest").asString)
        assertEquals(Declare.sha256(calls[1].body), body.get("sbomDigest").asString)
        assertEquals("sentomaru-declare-source", JsonParser.parseString(body.get("provenanceJson").asString).asJsonObject.get("kind").asString)
        val result = JsonParser.parseString(tmp.root.resolve("source.json").readText()).asJsonObject
        assertEquals(("8a6c1d2e-0000-4000-8000-000000000002" to "created"), result.get("buildId").asString to result.get("build").asString)
        assertTrue(seen.none { it.path.endsWith("/shield/builds") })
        for (secret in listOf(jwt, requestToken, exchanged)) assertFalse(secret, (r.out + r.err).contains(secret))
    }

    @Test fun aSourceBuildRefusalStopsBeforeTheSbom() {
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds"] = 422 to """{"code":"source-build-role-not-declared"}"""
        val r = declareSource("backend", file("publish.zip"))
        assertEquals(8, r.exit); assertTrue(r.err, "source-build-role-not-declared" in r.err)
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds"] = 503 to """{"code":"source-build-unavailable"}"""
        val down = declareSource("web", file("dist2.zip"))
        assertEquals(8, down.exit); assertTrue(down.err, "registry-unavailable" in down.err)
        assertTrue(seen.none { it.path.endsWith("/sboms") })
    }

    @Test fun noDependenciesIsDeclaredBetweenTheBuildAndTheSbom() {
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds"] = 201 to """{"id":"8a6c1d2e-0000-4000-8000-000000000002"}"""
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds/no-dependencies"] = 201 to """{"id":"8a6c1d2e-0000-4000-8000-000000000003"}"""
        val bundle = file("static-site.tar.gz", "bundle without dependencies")
        val r = declareSource("web", bundle, "--no-dependencies", "--out", tmp.root.resolve("nodeps.json").path)
        assertEquals(r.err, 0, r.exit)
        val calls = seen.filter { it.path.contains("/shield/") }
        assertEquals(listOf("/v1/ebees/ecommerce/hml/shield/source-builds", "/v1/ebees/ecommerce/hml/shield/source-builds/no-dependencies",
            "/v1/ebees/ecommerce/hml/shield/sboms"), calls.map { it.path })
        val body = JsonParser.parseString(String(calls[1].body)).asJsonObject
        assertEquals(setOf("commit", "artifactDigest"), body.keySet())
        assertEquals(Declare.sha256(bundle.readBytes()), body.get("artifactDigest").asString)
        assertEquals("declared", JsonParser.parseString(tmp.root.resolve("nodeps.json").readText()).asJsonObject.get("noDependencies").asString)
    }

    @Test fun aNoDependenciesRefusalStopsBeforeTheSbomAndTheFlagNeedsSource() {
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds"] = 201 to """{"id":"8a6c1d2e-0000-4000-8000-000000000002"}"""
        answers["POST /v1/ebees/ecommerce/hml/shield/source-builds/no-dependencies"] = 422 to """{"code":"no-dependencies-role-not-eligible"}"""
        val r = declareSource("web", file("site2.zip"), "--no-dependencies")
        assertEquals(8, r.exit); assertTrue(r.err, "no-dependencies-role-not-eligible" in r.err)
        assertTrue(seen.none { it.path.endsWith("/sboms") })
        seen.clear()
        assertEquals(2, declare(file("x7.apk"), "--no-dependencies").exit)                              // an app build takes no declaration
        assertEquals(2, declareSource("web", file("x8.zip"), "--no-dependencies", "--no-dependencies").exit)
        assertTrue(seen.isEmpty())
    }

    @Test fun sourceUsageRefusesAppOptionsAndBadCommits() {
        assertEquals(2, declareSource("app", file("x1.zip")).exit)
        assertEquals(2, declareSource("web", file("x2.zip"), "--profile-id", "default-android").exit)
        assertEquals(2, declareSource("web", file("x3.zip"), "--play-signing-cert-sha256", "ab".repeat(32)).exit)
        assertEquals(2, declareSource("web", file("x4.zip"), env = oidcEnv).exit)                       // no --commit and no GITHUB_SHA
        assertEquals(2, declareSource("web", file("x5.zip"), "--commit", "abc123").exit)
        assertEquals(2, declare(file("x6.apk"), "--commit", commit).exit)                               // --commit without --source
        assertTrue(seen.isEmpty())
    }

    // ---- sbom

    private val lock = """
        |packages:
        |  http:
        |    dependency: "direct main"
        |    description:
        |      name: http
        |      sha256: "${"aa".repeat(32)}"
        |      url: "https://pub.dev"
        |    source: hosted
        |    version: "1.2.0+1"
        |  sentomaru_flutter:
        |    dependency: "direct main"
        |    description:
        |      path: "sdk/flutter"
        |      ref: main
        |      resolved-ref: "${"0123456789".repeat(4)}"
        |      url: "https://git.example.com/vendor/sdk.git"
        |    source: git
        |    version: "1.0.0"
        |  test:
        |    dependency: "direct dev"
        |    description:
        |      name: test
        |      sha256: "${"bb".repeat(32)}"
        |      url: "https://pub.dev"
        |    source: hosted
        |    version: "1.25.0"
        |sdks:
        |  dart: ">=3.5.0 <4.0.0"
        |""".trimMargin()

    private val deps = """{"root":"app","packages":[
        |{"name":"app","version":"1.0.0","kind":"root","source":"root","dependencies":["http","sentomaru_flutter","flutter","test"],"directDependencies":["http","sentomaru_flutter","flutter"]},
        |{"name":"http","version":"1.2.0+1","kind":"direct","source":"hosted","dependencies":["meta"]},
        |{"name":"meta","version":"1.15.0","kind":"transitive","source":"hosted","dependencies":[]},
        |{"name":"flutter","version":"0.0.0","kind":"direct","source":"sdk","dependencies":["meta"]},
        |{"name":"sentomaru_flutter","version":"1.0.0","kind":"direct","source":"git","dependencies":["http"]},
        |{"name":"test","version":"1.25.0","kind":"dev","source":"hosted","dependencies":[]}]}""".trimMargin()

    private val gradleBom = """{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
        |{"type":"library","bom-ref":"pkg:maven/io.flutter/flutter_embedding_release@1.0.0","name":"flutter_embedding_release","purl":"pkg:maven/io.flutter/flutter_embedding_release@1.0.0"}]}""".trimMargin()

    private fun flutterProject(): File {
        val project = tmp.newFolder("flutter-app")
        project.resolve("pubspec.yaml").writeText("name: app\n")
        project.resolve("pubspec.lock").writeText(lock)
        project.resolve("android").mkdirs()
        project.resolve("android/gradlew").writeText("#!/bin/sh\n")
        return project
    }

    @Test fun sbomMergesTheRuntimePubPackagesIntoTheGradleSbom() {
        val project = flutterProject()
        val calls = ArrayList<Pair<List<String>, Map<String, String>>>()
        Sbom.exec = { command, dir, extra, capture ->
            calls += command to extra
            if (command.first() == "flutter") { assertEquals(project, dir); 0 to "Resolving...\n$deps" }
            else {
                assertEquals(project.resolve("android"), dir); assertFalse(capture)
                File(extra.getValue("SENTOMARU_SBOM_DIR"), "bom.json").writeText(gradleBom)
                assertTrue(File(command[command.indexOf("--init-script") + 1]).readText().contains(Sbom.PLUGIN))
                0 to ""
            }
        }
        val out = tmp.root.resolve("sbom/out.json")
        val r = cli("sbom", "--project", project.path, "--out", out.path)
        assertEquals(r.err, 0, r.exit)
        assertTrue(r.err, r.err.startsWith("sbom-notice: network-required: ") && Sbom.PLUGIN in r.err && "--gradle-bom" in r.err)
        assertEquals(":app", calls.first { it.first.first() != "flutter" }.second["SENTOMARU_SBOM_MODULE"])
        assertEquals("releaseRuntimeClasspath", calls.first { it.first.first() != "flutter" }.second["SENTOMARU_SBOM_CONFIGURATION"])
        val components = JsonParser.parseString(out.readText()).asJsonObject.getAsJsonArray("components").map { it.asJsonObject }
        val refs = components.map { it.get("bom-ref").asString }
        assertEquals(listOf("pkg:maven/io.flutter/flutter_embedding_release@1.0.0", "pkg:pub/http@1.2.0%2B1", "pkg:pub/meta@1.15.0",
            "pkg:pub/sentomaru_flutter@1.0.0"), refs)
        assertEquals("aa".repeat(32), components[1].getAsJsonArray("hashes")[0].asJsonObject.get("content").asString)
        assertEquals("https://git.example.com/vendor/sdk.git#${"0123456789".repeat(4)}",
            components[3].getAsJsonArray("externalReferences")[0].asJsonObject.get("url").asString)
        assertTrue(r.out, "\"pub\": 3" in r.out && Declare.sha256(out.readBytes()) in r.out)
    }

    @Test fun sbomWithPrebuiltInputsRunsNoProcess() {
        val project = flutterProject()
        Sbom.exec = { _, _, _, _ -> error("no process expected") }
        val out = tmp.root.resolve("prebuilt.json")
        val r = cli("sbom", "--project", project.path, "--out", out.path, "--gradle-bom", file("g.json", gradleBom).path,
            "--pub-deps", file("d.json", deps).path)
        assertEquals(r.err, 0, r.exit)
        assertFalse(r.err, "sbom-notice" in r.err)   // no Gradle run, no network notice
        assertEquals(4, JsonParser.parseString(out.readText()).asJsonObject.getAsJsonArray("components").size())
    }

    /** D2 (w228): a `pub deps` whose root has no directDependencies used to give exit 0 and zero Dart packages. It is now an input-format refusal. */
    @Test fun sbomRefusesPubDepsWithoutDirectDependencies() {
        val project = flutterProject()
        val old = deps.replace(""","directDependencies":["http","sentomaru_flutter","flutter"]""", "")
        assertFalse(old, "directDependencies" in old)
        val r = cli("sbom", "--project", project.path, "--out", tmp.root.resolve("old.json").path,
            "--gradle-bom", file("g.json", gradleBom).path, "--pub-deps", file("d.json", old).path)
        assertEquals(r.err, 3, r.exit)
        assertTrue(r.err, "input-format" in r.err && "directDependencies" in r.err)
        // an empty list is a valid project with no dependency: no refusal
        val none = deps.replace(""""directDependencies":["http","sentomaru_flutter","flutter"]""", """"directDependencies":[]""")
        val ok = cli("sbom", "--project", project.path, "--out", tmp.root.resolve("none.json").path,
            "--gradle-bom", file("g2.json", gradleBom).path, "--pub-deps", file("d2.json", none).path)
        assertEquals(ok.err, 0, ok.exit)
    }

    @Test fun sbomRefusals() {
        val project = flutterProject()
        project.resolve("pubspec.lock").writeText(lock.replace("resolved-ref", "ref-missing"))
        val gitWithoutRef = cli("sbom", "--project", project.path, "--out", tmp.root.resolve("x.json").path,
            "--gradle-bom", file("g.json", gradleBom).path, "--pub-deps", file("d.json", deps).path)
        assertEquals(3, gitWithoutRef.exit); assertTrue(gitWithoutRef.err, "resolved-ref" in gitWithoutRef.err)
        Sbom.exec = { _, _, _, _ -> 1 to "" }
        val android = tmp.newFolder("android-app").apply { resolve("gradlew").writeText("") }
        val failed = cli("sbom", "--project", android.path, "--out", tmp.root.resolve("y.json").path)
        assertEquals(3, failed.exit); assertTrue(failed.err, "cyclonedxBom exited 1" in failed.err)
        assertEquals(2, cli("sbom", "--project", android.path, "--out", "z.json", "--module", "app;rm").exit)
        assertEquals(2, cli("sbom", "--project", android.path, "--out", "z.json", "--pub-deps", "d.json").exit)
        val big = """{"components":[${(1..5001).joinToString(",") { """{"bom-ref":"r$it"}""" }}]}"""
        val tooMany = cli("sbom", "--project", android.path, "--out", tmp.root.resolve("w.json").path, "--gradle-bom", file("big.json", big).path)
        assertEquals(3, tooMany.exit); assertTrue(tooMany.err, "input-too-large" in tooMany.err)
    }

    // ---- profile fetch

    private val profileJson = """{"schemaVersion":"1","kind":"protect","profileId":"default","scope":{"organization":"ebees","app":"ecommerce","environment":"hml"},"controls":{"runtime-injection":{"version":"1"}}}"""

    @Test fun profileFetchWritesTheServerProfileAsIs() {
        answers["GET /v1/ebees/ecommerce/hml/devsecops/profiles/default"] = 200 to profileJson
        val out = tmp.root.resolve("p/profile.json")
        val r = cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "default", "--out", out.path)
        assertEquals(r.err, 0, r.exit)
        assertEquals(profileJson, out.readText())
        assertTrue(r.out, Declare.sha256(profileJson.toByteArray()) in r.out)
        assertEquals("Bearer $exchanged", seen.first { it.path.endsWith("/profiles/default") }.authorization)
    }

    @Test fun profileFetchChecksTheAnnouncedDigestAndTakesTheSharedIdRule() {
        // 0276: the server announces the SHA-256 of the bytes; an id with `_` (the Shield's form) is valid now.
        val path = "GET /v1/ebees/ecommerce/hml/devsecops/profiles/android_lab_build"
        val json = profileJson.replace("\"default\"", "\"android_lab_build\"")
        answers[path] = 200 to json
        answerHeaders[path] = mapOf("Sentomaru-Profile-Sha256" to Declare.sha256(json.toByteArray()), "Sentomaru-Profile-Version" to "3")
        val ok = tmp.root.resolve("lab.json")
        val r = cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "android_lab_build", "--out", ok.path)
        assertEquals(r.err, 0, r.exit)
        assertEquals(json, ok.readText())
        answerHeaders[path] = mapOf("Sentomaru-Profile-Sha256" to "00".repeat(32))
        val wrong = cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "android_lab_build", "--out", tmp.root.resolve("lab2.json").path)
        assertEquals(4, wrong.exit); assertTrue(wrong.err, "announced" in wrong.err)
        assertFalse(tmp.root.resolve("lab2.json").exists())
    }

    @Test fun profileFetchRefusesAnotherScopeOrAMissingProfile() {
        answers["GET /v1/ebees/ecommerce/hml/devsecops/profiles/default"] = 200 to profileJson.replace("\"hml\"", "\"prod\"")
        assertEquals(4, cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "default", "--out", tmp.root.resolve("a.json").path).exit)
        assertFalse(tmp.root.resolve("a.json").exists())
        answers.remove("GET /v1/ebees/ecommerce/hml/devsecops/profiles/default")
        val missing = cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "default", "--out", tmp.root.resolve("b.json").path)
        assertEquals(4, missing.exit); assertTrue(missing.err, "not found" in missing.err)
        assertEquals(2, cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "Bad_Id", "--out", "c.json").exit)
        assertEquals(2, cli("profile", "get").exit)
    }

    // ---- protect: a real run takes the OIDC credential too

    @Test fun protectRealRunWithoutBuilderTokenStillNamesTheMissingCredential() {
        // No fixed token and no OIDC: the protect run refuses as before (credential before the address).
        val profile = file("profile.json", profileJson)
        val r = cli("--input", file("in.aab").path, "--profile", profile.path, "--out", tmp.newFolder("o").path, env = emptyMap())
        assertEquals(8, r.exit)
        assertTrue(r.err, "credential-missing" in r.err)
    }
}
