package br.com.ebees.sentomaru.protect

import com.google.gson.GsonBuilder
import java.io.File
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/**
 * Plano 37, item 10.2-2 (atrito A8): `sentomaru profile fetch --scope ORG/APP/ENV --id ID --out FILE` reads the
 * scope's protect profile from the server, so the client references it by id (like Appdome's "Fusion Set") instead of
 * keeping a file and a hand-computed SHA-256 pin. The bytes are validated as protect-profile v1 (the same reader as
 * `--profile`), must carry the requested id and the scope, and are written as-is; the SHA-256 printed is the digest of
 * those bytes (the one `protect` reports and `declare` records).
 *
 * Server route (migration 0276): `GET /v1/{org}/{app}/{env}/devsecops/profiles/{id}` answers the stored profile bytes, with
 * their SHA-256 in `Sentomaru-Profile-Sha256` and the version in `Sentomaru-Profile-Version`, to the `shield-builder`
 * credential (fixed or by the OIDC exchange). When the header is present it must be the digest of the bytes received
 * (`profile-format` otherwise). A server without the migration, or a scope without that profile, answers 404 and the
 * client passes a file (`profile:` of the Action).
 */
object ProfileFetch {
    private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val SCOPE = Regex("""\A([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})\z""")
    private val ID = Regex("""\A[a-z0-9][a-z0-9_-]{1,63}\z""") // 0276: the id rule shared with the Shield (plano 37, A6)
    private val default: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER).build()

    const val USAGE = "usage: sentomaru profile fetch --scope ORG/APP/ENV --id ID --out FILE"

    /** Test seam: the HTTP client. */
    internal var client: HttpClient = default

    fun run(args: List<String>, env: Map<String, String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        if (args.drop(1) == listOf("--help") || args == listOf("--help")) { out(USAGE); return 0 }
        return try {
            if (args.firstOrNull() != "fetch") throw ProtectException(ErrorCode.USAGE, USAGE)
            val o = HashMap<String, String>()
            val rest = args.drop(1)
            if (rest.size % 2 != 0) throw ProtectException(ErrorCode.USAGE, USAGE)
            rest.chunked(2).forEach { (k, v) ->
                if (k !in setOf("--scope", "--id", "--out") || k in o || v.isEmpty() || v.startsWith("--")) throw ProtectException(ErrorCode.USAGE, USAGE)
                o[k] = v
            }
            if (o.size != 3) throw ProtectException(ErrorCode.USAGE, USAGE)
            val scope = SCOPE.matchEntire(o.getValue("--scope"))?.destructured?.let { (a, b, c) -> Scope(a, b, c) }
                ?: throw ProtectException(ErrorCode.USAGE, "--scope must be org/app/env")
            val id = o.getValue("--id").takeIf(ID::matches) ?: throw ProtectException(ErrorCode.USAGE, "--id is not a protect profile id")
            val target = File(o.getValue("--out"))

            CiCredential.present(env, scope)
            val api = Registry.address(env["SENTOMARU_API"])
            val token = CiCredential.token(env, api, scope)
            val uri = api.resolve("${api.path.trimEnd('/')}/v1/${scope.organization}/${scope.app}/${scope.environment}/devsecops/profiles/$id")
            val request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(20))
                .header("Authorization", "Bearer $token").header("Accept", "application/json")
                .header("User-Agent", "sentomaru-cli/${Cli.BUILD}").GET().build()
            val response = try {
                client.send(request, HttpResponse.BodyHandlers.ofByteArray())
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "interrupted")
            } catch (e: Exception) {
                throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "API unreachable (${e.javaClass.simpleName})")
            }
            val status = response.statusCode()
            when {
                status == 200 -> Unit
                status == 404 -> throw ProtectException(ErrorCode.PROFILE_FORMAT, "profile $id not found in $scope (pass a profile file)")
                status == 401 || status == 403 -> throw ProtectException(ErrorCode.CREDENTIAL_MISSING, "profile read refused ($status)")
                status >= 500 || status == 429 -> throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "profile read ($status)")
                else -> throw ProtectException(ErrorCode.PROFILE_FORMAT, "profile read answered $status")
            }
            val bytes = response.body()
            if (bytes.size > Profile.MAX_BYTES) throw ProtectException(ErrorCode.PROFILE_FORMAT, "above 1 MiB")
            val profile = Profile.parse(bytes)
            val announced = response.headers().firstValue("Sentomaru-Profile-Sha256").orElse(null)
            if (announced != null && announced != profile.sha256) throw ProtectException(ErrorCode.PROFILE_FORMAT, "the bytes are not the profile the server announced")
            if (profile.id != id) throw ProtectException(ErrorCode.PROFILE_FORMAT, "the server answered another profile id")
            if (profile.scope != scope) throw ProtectException(ErrorCode.SCOPE_MISMATCH, "the server profile is of another scope")
            target.absoluteFile.parentFile?.mkdirs()
            target.writeBytes(bytes)
            out(gson.toJson(linkedMapOf("profile" to target.path, "id" to profile.id, "sha256" to profile.sha256)))
            0
        } catch (e: ProtectException) {
            err(gson.toJson(mapOf("code" to e.error.code, "detail" to e.detail)))
            e.error.exit
        } catch (e: Exception) {
            err(gson.toJson(mapOf("code" to ErrorCode.INTERNAL.code, "detail" to e.javaClass.simpleName)))
            ErrorCode.INTERNAL.exit
        }
    }
}
