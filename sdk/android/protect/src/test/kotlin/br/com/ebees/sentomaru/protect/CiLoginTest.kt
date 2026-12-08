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
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Plano 41 (C1, C3): `sentomaru ci login` and the credential sources of [CiCredential] on every CI platform, against a
 * loopback stand-in of the runner OIDC endpoints (GitHub, Azure DevOps) and of the Sentomaru API that records every
 * request. Nothing here talks to HML or production; every token is a fixture built at run time.
 */
class CiLoginTest {
    @get:Rule val tmp = TemporaryFolder()

    private class Seen(val method: String, val path: String, val query: String?, val authorization: String?, val contentType: String?, val body: String)

    private lateinit var server: HttpServer
    private val seen = CopyOnWriteArrayList<Seen>()
    private val answers = HashMap<String, Pair<Int, String>>()

    private fun jwt(subject: String) = listOf("""{"alg":"none"}""", """{"sub":"$subject"}""", "fixture-signature")
        .joinToString(".") { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it.toByteArray()) }
    private val githubJwt = jwt("repo:github-fixture")
    private val azureJwt = jwt("sc://azure-fixture")
    private val givenJwt = jwt("project_path:gitlab-fixture")
    private val requestToken = "runner-request-token-fixture"
    private val accessToken = "azure-system-access-token-fixture"
    private val exchanged = "exchanged-shield-builder-fixture"
    private val code = "ABCDEFGHJKMNPQRSTVWX"
    private val shownCode = "abcde-FGHJK mnpqr-stvwx"
    private val secrets get() = listOf(githubJwt, azureJwt, givenJwt, requestToken, accessToken, exchanged, code, shownCode, "ABCDE-FGHJK")
    private val expires = Instant.now().plus(Duration.ofHours(1)).truncatedTo(ChronoUnit.SECONDS)
    private val profileJson = """{"schemaVersion":"1","kind":"protect","profileId":"default","scope":{"organization":"ebees","app":"ecommerce","environment":"hml"},"controls":{"runtime-injection":{"version":"1"}}}"""

    @Before fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { x -> handle(x) }
        server.start()
        answers["GET /oidc"] = 200 to """{"value":"$githubJwt"}"""
        answers["POST /azure/oidc"] = 200 to """{"oidcToken":"$azureJwt"}"""
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged","expiresAt":"$expires","platform":"github","paired":true}"""
        answers["GET /v1/ebees/ecommerce/hml/devsecops/profiles/default"] = 200 to profileJson
    }

    @After fun stop() {
        server.stop(0)
        CiCredential.clock = Instant::now
    }

    private fun handle(x: HttpExchange) {
        val body = String(x.requestBody.readBytes())
        seen += Seen(x.requestMethod, x.requestURI.path, x.requestURI.rawQuery, x.requestHeaders.getFirst("Authorization"),
            x.requestHeaders.getFirst("Content-Type"), body)
        val (status, answer) = answers["${x.requestMethod} ${x.requestURI.path}"] ?: (404 to """{"code":"not-found"}""")
        val bytes = answer.toByteArray()
        x.sendResponseHeaders(status, bytes.size.toLong())
        x.responseBody.use { it.write(bytes) }
    }

    private val api get() = "http://127.0.0.1:${server.address.port}"
    private val credential get() = tmp.root.resolve("cred/sentomaru-ci-credential.json")
    private val base get() = mapOf("SENTOMARU_API" to api, "SENTOMARU_CI_CREDENTIAL_FILE" to credential.path)
    private val github get() = base + mapOf("GITHUB_ACTIONS" to "true", "ACTIONS_ID_TOKEN_REQUEST_URL" to "$api/oidc?api-version=2.0",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN" to requestToken)
    private val azure get() = base + mapOf("TF_BUILD" to "True", "SYSTEM_OIDCREQUESTURI" to "$api/azure/oidc",
        "SYSTEM_ACCESSTOKEN" to accessToken, "SENTOMARU_AZURE_SERVICE_CONNECTION_ID" to "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")

    private data class Result(val exit: Int, val out: String, val err: String)

    private fun cli(vararg args: String, env: Map<String, String>): Result {
        val out = StringBuilder(); val err = StringBuilder()
        val exit = Cli.run(args.toList(), env, { out.append(it).append('\n') }, { err.append(it).append('\n') })
        val r = Result(exit, out.toString(), err.toString())
        for (secret in secrets) assertFalse("a secret reached stdout/stderr", (r.out + r.err).contains(secret))
        return r
    }

    private fun login(env: Map<String, String>, vararg extra: String) = cli("ci", "login", "--scope", "ebees/ecommerce/hml", *extra, env = env)

    private fun exchangeBody() = JsonParser.parseString(seen.single { it.path == "/v1/auth/ci/token" }.body).asJsonObject

    private fun saved(scope: String, expiresAt: Instant, token: String = "saved-credential-fixture", file: File = credential): File {
        file.parentFile.mkdirs()
        file.writeText("""{"scope":"$scope","token":"$token","expiresAt":"$expiresAt"}""")
        Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
        return file
    }

    private fun fetchProfile(env: Map<String, String>) =
        cli("profile", "fetch", "--scope", "ebees/ecommerce/hml", "--id", "default", "--out", tmp.root.resolve("p-${System.nanoTime()}.json").path, env = env)

    // ---- GitHub, the pairing code, the credential file

    @Test fun githubLoginPairsWritesTheCredentialAndTheNextCommandReusesIt() {
        val githubEnv = tmp.newFile("github-env")
        val r = login(github + ("GITHUB_ENV" to githubEnv.path), "--pair", shownCode)
        assertEquals(r.err, 0, r.exit)
        assertEquals("sentomaru ci login: github ebees/ecommerce/hml paired, expires $expires\n", r.out)
        val oidc = seen.single { it.path == "/oidc" }
        assertEquals("bearer $requestToken", oidc.authorization)
        assertTrue(oidc.query!!, oidc.query.endsWith("&audience=sentomaru"))
        val body = exchangeBody()
        assertEquals(setOf("token", "scope", "pairingCode"), body.keySet())
        assertEquals(githubJwt, body.get("token").asString)
        assertEquals("ebees/ecommerce/hml", body.get("scope").asString)
        assertEquals(code, body.get("pairingCode").asString) // normalized: uppercase, no dash, no space
        assertNull(seen.single { it.path == "/v1/auth/ci/token" }.authorization)

        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(credential.toPath())))
        val file = JsonParser.parseString(credential.readText()).asJsonObject
        assertEquals("ebees/ecommerce/hml", file.get("scope").asString)
        assertEquals(exchanged, file.get("token").asString)
        assertEquals(expires, Instant.parse(file.get("expiresAt").asString))
        assertEquals("SENTOMARU_CI_CREDENTIAL_FILE=${credential.path}\n", githubEnv.readText())

        // The next command of the job: the saved credential, no second OIDC request and no second exchange.
        val next = fetchProfile(github)
        assertEquals(next.err, 0, next.exit)
        assertEquals(1, seen.count { it.path == "/v1/auth/ci/token" })
        assertEquals(1, seen.count { it.path == "/oidc" })
        assertEquals("Bearer $exchanged", seen.last().authorization)
    }

    @Test fun theDefaultPathIsUnderTheRunnerTempAndGoesToGithubEnv() {
        val runnerTemp = tmp.newFolder("runner-temp")
        val githubEnv = tmp.newFile("github-env")
        val env = github - "SENTOMARU_CI_CREDENTIAL_FILE" + mapOf("RUNNER_TEMP" to runnerTemp.path, "GITHUB_ENV" to githubEnv.path)
        assertEquals(0, login(env).exit)
        val written = File(runnerTemp, "sentomaru-ci-credential.json").absoluteFile
        assertTrue(written.isFile)
        assertEquals("SENTOMARU_CI_CREDENTIAL_FILE=${written.path}\n", githubEnv.readText())
        // Azure DevOps agents: AGENT_TEMPDIRECTORY; otherwise TMPDIR.
        assertEquals(File("/agent/tmp/sentomaru-ci-credential.json"), CiCredential.CredentialFile.path(mapOf("AGENT_TEMPDIRECTORY" to "/agent/tmp")))
        assertEquals(File("/t/sentomaru-ci-credential.json"), CiCredential.CredentialFile.path(mapOf("TMPDIR" to "/t")))
        assertEquals(File("/tmp/sentomaru-ci-credential.json"), CiCredential.CredentialFile.path(emptyMap()))
    }

    @Test fun withoutACodeTheBodyHasNoPairingCodeAndTheLineSaysConnected() {
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged","expiresAt":"$expires","platform":"github","paired":false}"""
        val r = login(github)
        assertEquals(r.err, 0, r.exit)
        assertFalse(exchangeBody().has("pairingCode"))
        assertEquals("sentomaru ci login: github ebees/ecommerce/hml connected, expires $expires\n", r.out)
    }

    @Test fun theCodeMayComeFromTheEnvironment() {
        val r = login(github + ("SENTOMARU_CI_PAIR" to shownCode))
        assertEquals(r.err, 0, r.exit)
        assertEquals(code, exchangeBody().get("pairingCode").asString)
    }

    @Test fun aMalformedCodeIsRefusedWithoutNetwork() {
        for (bad in listOf("ABCDE-FGHJK-MNPQR-STVW", "ABCDE-FGHJK-MNPQR-STVWXY", "ABCDE-FGHIK-MNPQR-STVWX", "ABCDE-FGHJK-MNPQR-STVWU",
            "ABCDE_FGHJK_MNPQR_STVWX", "ABCDÉ-FGHJK-MNPQR-STVWX")) {
            val r = login(github, "--pair", bad)
            assertEquals(bad, 2, r.exit)
            assertTrue(r.err, "usage" in r.err)
            assertFalse(r.err, bad in r.err)
        }
        assertEquals(2, login(github + ("SENTOMARU_CI_PAIR" to "short")).exit)
        assertTrue(seen.isEmpty())
        assertFalse(credential.exists())
    }

    @Test fun usage() {
        assertEquals(0, cli("ci", "login", "--help", env = base).exit)
        assertEquals(0, cli("ci", "--help", env = base).exit)
        assertEquals(2, cli("ci", "logout", env = github).exit)
        assertEquals(2, cli("ci", "login", env = github).exit)
        assertEquals(2, cli("ci", "login", "--scope", "Bad/Scope", env = github).exit)
        assertEquals(2, login(github, "--bogus", "x").exit)
        assertEquals(2, login(github, "--scope", "ebees/ecommerce/prod").exit)
        assertEquals(2, login(github - "SENTOMARU_API").exit)
        assertTrue(seen.none { it.path == "/v1/auth/ci/token" })
    }

    // ---- the CI key

    @Test fun aCiKeyIsRecognisedWithoutExchangeAndRefusesAPairingCode() {
        val key = github + ("SENTOMARU_BUILDER_TOKEN" to "ci-key-fixture")
        val r = login(key)
        assertEquals(r.err, 0, r.exit)
        assertTrue(r.out, "github ebees/ecommerce/hml connected" in r.out && "CI key" in r.out)
        assertFalse(r.out, "ci-key-fixture" in r.out)
        assertTrue(seen.isEmpty())
        assertFalse(credential.exists())
        val paired = login(key, "--pair", shownCode)
        assertEquals(2, paired.exit); assertTrue(paired.err, "usage" in paired.err)
        assertEquals(2, login(key + ("SENTOMARU_CI_PAIR" to shownCode)).exit)
        assertTrue(seen.isEmpty())
    }

    // ---- other platforms

    @Test fun gitlabCircleciAndJenkinsNeedTheGivenOidcTokenAndTheErrorNamesIt() {
        for ((variable, value) in listOf("GITLAB_CI" to "true", "CIRCLECI" to "true", "JENKINS_URL" to "https://jenkins.example")) {
            val r = login(base + (variable to value), "--pair", shownCode)
            assertEquals(variable, 8, r.exit)
            assertTrue(r.err, "credential-missing" in r.err && "SENTOMARU_OIDC_TOKEN" in r.err && "SENTOMARU_BUILDER_TOKEN" in r.err)
        }
        assertTrue(seen.isEmpty())
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged","expiresAt":"$expires","platform":"gitlab","paired":true}"""
        val r = login(base + mapOf("GITLAB_CI" to "true", "SENTOMARU_OIDC_TOKEN" to givenJwt), "--pair", shownCode)
        assertEquals(r.err, 0, r.exit)
        assertEquals("sentomaru ci login: gitlab ebees/ecommerce/hml paired, expires $expires\n", r.out)
        assertEquals(givenJwt, exchangeBody().get("token").asString)
        assertEquals(listOf("/v1/auth/ci/token"), seen.map { it.path }) // no runner request
        assertEquals(CiCredential.Platform.CIRCLECI, CiCredential.Platform.detect(mapOf("CIRCLECI" to "true")))
        assertEquals(CiCredential.Platform.JENKINS, CiCredential.Platform.detect(mapOf("JENKINS_URL" to "https://j")))
        assertEquals(CiCredential.Platform.OTHER, CiCredential.Platform.detect(emptyMap()))
    }

    @Test fun aGivenOidcTokenMustLookLikeAJwt() {
        val r = login(base + mapOf("GITLAB_CI" to "true", "SENTOMARU_OIDC_TOKEN" to "not-a-jwt"))
        assertEquals(8, r.exit); assertTrue(r.err, "SENTOMARU_OIDC_TOKEN is not an OIDC token" in r.err)
        assertTrue(seen.isEmpty())
    }

    @Test fun bitbucketTakesTheStepOidcToken() {
        val missing = login(base + ("BITBUCKET_BUILD_NUMBER" to "7"))
        assertEquals(8, missing.exit); assertTrue(missing.err, "oidc: true" in missing.err)
        assertTrue(seen.isEmpty())
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged","expiresAt":"$expires","platform":"bitbucket","paired":false}"""
        val r = login(base + mapOf("BITBUCKET_BUILD_NUMBER" to "7", "BITBUCKET_STEP_OIDC_TOKEN" to givenJwt))
        assertEquals(r.err, 0, r.exit)
        assertTrue(r.out, "bitbucket ebees/ecommerce/hml connected" in r.out)
        assertEquals(givenJwt, exchangeBody().get("token").asString)
        assertEquals(CiCredential.Platform.BITBUCKET, CiCredential.Platform.detect(mapOf("BITBUCKET_BUILD_NUMBER" to "7")))
    }

    @Test fun azureDevopsAsksTheOidcRequestUriWithTheJobAccessToken() {
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged","expiresAt":"$expires","platform":"azure-devops","paired":true}"""
        val r = login(azure, "--pair", shownCode)
        assertEquals(r.err, 0, r.exit)
        assertEquals("sentomaru ci login: azure-devops ebees/ecommerce/hml paired, expires $expires\n", r.out)
        val oidc = seen.single { it.path == "/azure/oidc" }
        assertEquals("POST", oidc.method)
        assertEquals("Bearer $accessToken", oidc.authorization)
        assertEquals("application/json", oidc.contentType)
        assertEquals("{}", oidc.body)
        assertEquals("api-version=7.1&serviceConnectionId=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", oidc.query)
        assertEquals(azureJwt, exchangeBody().get("token").asString)
        assertEquals(code, exchangeBody().get("pairingCode").asString)
    }

    @Test fun azureDevopsNamesWhatIsMissingAndWantsHttps() {
        val noAccess = login(azure - "SYSTEM_ACCESSTOKEN")
        assertEquals(8, noAccess.exit); assertTrue(noAccess.err, "SYSTEM_ACCESSTOKEN" in noAccess.err)
        val noConnection = login(azure - "SENTOMARU_AZURE_SERVICE_CONNECTION_ID")
        assertEquals(8, noConnection.exit); assertTrue(noConnection.err, "SENTOMARU_AZURE_SERVICE_CONNECTION_ID" in noConnection.err)
        val badConnection = login(azure + ("SENTOMARU_AZURE_SERVICE_CONNECTION_ID" to "a&b=c"))
        assertEquals(8, badConnection.exit)
        val http = login(azure + ("SYSTEM_OIDCREQUESTURI" to "http://dev.azure.example/oidc"))
        assertEquals(8, http.exit); assertTrue(http.err, "SYSTEM_OIDCREQUESTURI is not an https URL" in http.err)
        val userInfo = login(azure + ("SYSTEM_OIDCREQUESTURI" to "https://user@dev.azure.example/oidc"))
        assertEquals(8, userInfo.exit)
        assertTrue(seen.isEmpty())
        answers["POST /azure/oidc"] = 401 to "{}"
        assertEquals(8, login(azure).exit)
        assertTrue(seen.none { it.path == "/v1/auth/ci/token" })
    }

    // ---- the exchange refusals of plano 41

    @Test fun theNewRefusalsMapToStableCodes() {
        answers["POST /v1/auth/ci/token"] = 403 to """{"code":"ci-pairing-invalid"}"""
        val pairing = login(github, "--pair", shownCode)
        assertEquals(8, pairing.exit); assertTrue(pairing.err, "credential-missing" in pairing.err && "ci-pairing-invalid" in pairing.err)
        answers["POST /v1/auth/ci/token"] = 403 to """{"code":"ci-issuer-off"}"""
        val off = login(github)
        assertEquals(8, off.exit); assertTrue(off.err, "entitlement-denied" in off.err && "ci-issuer-off" in off.err)
        answers["POST /v1/auth/ci/token"] = 403 to """{"code":"ci-trust-not-found"}"""
        val untrusted = login(github)
        assertEquals(4, untrusted.exit); assertTrue(untrusted.err, "scope-mismatch" in untrusted.err && "--pair" in untrusted.err)
        answers["POST /v1/auth/ci/token"] = 409 to """{"code":"ci-token-replayed"}"""
        assertEquals(8, login(github).exit)
        answers["POST /v1/auth/ci/token"] = 503 to """{"code":"ci-oidc-unavailable"}"""
        val down = login(github)
        assertEquals(8, down.exit); assertTrue(down.err, "registry-unavailable" in down.err)
        answers["POST /v1/auth/ci/token"] = 200 to """{"token":"$exchanged"}"""
        assertEquals(8, login(github).exit) // ci login needs the expiry to save the credential
        assertFalse(credential.exists())
    }

    // ---- the saved credential as a source

    @Test fun aSavedCredentialOfTheSameScopeIsUsedWithoutOidc() {
        saved("ebees/ecommerce/hml", Instant.now().plus(Duration.ofMinutes(30)))
        // Not even an OIDC source: the saved credential is enough (present() needs no network).
        val r = fetchProfile(base)
        assertEquals(r.err, 0, r.exit)
        assertEquals(listOf("/v1/ebees/ecommerce/hml/devsecops/profiles/default"), seen.map { it.path })
        assertEquals("Bearer saved-credential-fixture", seen.single().authorization)
    }

    @Test fun aSavedCredentialOfAnotherScopeOrNearExpiryIsIgnored() {
        saved("ebees/ecommerce/prod", Instant.now().plus(Duration.ofMinutes(30)))
        assertEquals(8, fetchProfile(base).exit)
        val other = fetchProfile(github)
        assertEquals(other.err, 0, other.exit)
        assertEquals(1, seen.count { it.path == "/v1/auth/ci/token" })
        assertEquals("Bearer $exchanged", seen.last().authorization)

        val now = Instant.parse("2026-12-01T12:00:00Z")
        CiCredential.clock = { now }
        saved("ebees/ecommerce/hml", now.plus(Duration.ofSeconds(119)))
        val env = mapOf("SENTOMARU_CI_CREDENTIAL_FILE" to credential.path)
        assertNull(CiCredential.CredentialFile.read(env, Scope("ebees", "ecommerce", "hml")))
        saved("ebees/ecommerce/hml", now.plus(Duration.ofMinutes(2)))
        assertEquals("saved-credential-fixture", CiCredential.CredentialFile.read(env, Scope("ebees", "ecommerce", "hml")))
    }

    @Test fun aFixedKeyWinsOverTheSavedCredential() {
        saved("ebees/ecommerce/hml", Instant.now().plus(Duration.ofMinutes(30)))
        val r = fetchProfile(base + ("SENTOMARU_BUILDER_TOKEN" to "ci-key-fixture"))
        assertEquals(r.err, 0, r.exit)
        assertEquals("Bearer ci-key-fixture", seen.single().authorization)
    }

    @Test fun aSavedCredentialOpenToOthersOrBehindASymlinkIsIgnored() {
        val env = mapOf("SENTOMARU_CI_CREDENTIAL_FILE" to credential.path)
        val scope = Scope("ebees", "ecommerce", "hml")
        saved("ebees/ecommerce/hml", Instant.now().plus(Duration.ofMinutes(30)))
        Files.setPosixFilePermissions(credential.toPath(), PosixFilePermissions.fromString("rw-r--r--"))
        assertNull(CiCredential.CredentialFile.read(env, scope))
        val real = saved("ebees/ecommerce/hml", Instant.now().plus(Duration.ofMinutes(30)), file = tmp.root.resolve("elsewhere.json"))
        credential.delete()
        Files.createSymbolicLink(credential.toPath(), real.toPath())
        assertNull(CiCredential.CredentialFile.read(env, scope))
    }

    @Test fun loginRefusesToWriteThroughASymlink() {
        val real = tmp.newFile("victim.txt").apply { writeText("untouched") }
        credential.parentFile.mkdirs()
        Files.createSymbolicLink(credential.toPath(), real.toPath())
        val r = login(github)
        assertEquals(2, r.exit); assertTrue(r.err, "output-unwritable" in r.err && "symbolic link" in r.err)
        assertEquals("untouched", real.readText())
        assertTrue(Files.isSymbolicLink(credential.toPath()))
    }

    @Test fun aSecondLoginReplacesTheFileAndKeepsItOwnerOnly() {
        saved("ebees/ecommerce/prod", Instant.now().plus(Duration.ofMinutes(30)))
        assertEquals(0, login(github).exit)
        assertEquals("ebees/ecommerce/hml", JsonParser.parseString(credential.readText()).asJsonObject.get("scope").asString)
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(credential.toPath())))
        assertTrue(credential.parentFile.listFiles()!!.none { it.name.endsWith(".tmp") })
    }
}
