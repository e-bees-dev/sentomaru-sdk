package br.com.ebees.sentomaru.protect

import com.google.gson.GsonBuilder
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardOpenOption

/**
 * Plano 41 (C1, C3): `sentomaru ci login --scope ORG/APP/ENV [--pair CODE]`, the same first step in every CI.
 *
 * It detects the platform ([CiCredential.Platform]), takes its OIDC token ([CiCredential.oidcToken]) and exchanges it at
 * `POST /v1/auth/ci/token` for a short `shield-builder` credential of the scope, with the single-use pairing code of
 * Console > Shield > Conectar CI on the first run (`--pair`, or better `SENTOMARU_CI_PAIR`, which keeps the code out of
 * the process list). The credential is written to [CiCredential.CredentialFile] (0600), where the next commands of the
 * job find it without a second exchange; on GitHub Actions the path also goes to `$GITHUB_ENV`.
 *
 * With a CI key in `SENTOMARU_BUILDER_TOKEN` there is nothing to exchange: the key is recognised, nothing is written,
 * and a pairing code is a `usage` refusal (keys are not paired).
 *
 * stdout is one line (platform, scope, `paired` or `connected`, expiry). The OIDC token, the code and the credential
 * never reach stdout, stderr or a report.
 */
object CiLogin {
    private val gson = GsonBuilder().disableHtmlEscaping().create()
    private val SCOPE = Regex("""\A([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})\z""")
    /** Crockford base32 without I, L, O and U; 20 characters once `-` and spaces are removed. */
    private val PAIR = Regex("""\A[0-9A-HJKMNP-TV-Z]{20}\z""")

    const val USAGE = "usage: sentomaru ci login --scope ORG/APP/ENV [--pair CODE]   (prefer the code in SENTOMARU_CI_PAIR)"

    fun run(args: List<String>, env: Map<String, String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        if (args == listOf("--help") || args == listOf("-h") || args.firstOrNull() == "login" && args.drop(1).let { it == listOf("--help") || it == listOf("-h") }) {
            out(HELP); return 0
        }
        return try {
            if (args.firstOrNull() != "login") throw ProtectException(ErrorCode.USAGE, USAGE)
            val o = HashMap<String, String>()
            val rest = args.drop(1)
            if (rest.size % 2 != 0) throw ProtectException(ErrorCode.USAGE, USAGE)
            rest.chunked(2).forEach { (k, v) ->
                if (k !in setOf("--scope", "--pair") || k in o || v.isEmpty() || v.startsWith("--")) throw ProtectException(ErrorCode.USAGE, USAGE)
                o[k] = v
            }
            val scope = o["--scope"]?.let(SCOPE::matchEntire)?.destructured?.let { (a, b, c) -> Scope(a, b, c) }
                ?: throw ProtectException(ErrorCode.USAGE, "--scope must be org/app/env")
            val given = o["--pair"] ?: env["SENTOMARU_CI_PAIR"]?.takeIf { it.isNotBlank() }
            val code = given?.let(::normalize)
            val platform = CiCredential.Platform.detect(env)

            if (CiCredential.fixed(env) != null) {
                if (code != null) throw ProtectException(ErrorCode.USAGE,
                    "a CI key (SENTOMARU_BUILDER_TOKEN) is not paired: remove --pair / SENTOMARU_CI_PAIR, or remove the key to pair by OIDC")
                Registry.address(env["SENTOMARU_API"])
                out("sentomaru ci login: ${platform.id} $scope connected (CI key in SENTOMARU_BUILDER_TOKEN; nothing exchanged)")
                return 0
            }
            CiCredential.oidcPresent(env) // a missing OIDC source is named before the address (no network)
            val api = Registry.address(env["SENTOMARU_API"])
            val answer = CiCredential.exchange(api, CiCredential.oidcToken(env), scope, code)
            val expiresAt = answer.expiresAt ?: throw ProtectException(ErrorCode.CREDENTIAL_MISSING, "token exchange answer has no expiresAt")
            val file = CiCredential.CredentialFile.write(env, scope, answer.token, expiresAt)
            if ((env["GITHUB_ACTIONS"] == "true") && !env["GITHUB_ENV"].isNullOrEmpty()) githubEnv(File(env.getValue("GITHUB_ENV")), file)
            out("sentomaru ci login: ${answer.platform ?: platform.id} $scope ${if (answer.paired) "paired" else "connected"}, expires $expiresAt")
            0
        } catch (e: ProtectException) {
            err(gson.toJson(mapOf("code" to e.error.code, "detail" to e.detail)))
            e.error.exit
        } catch (e: Exception) {
            err(gson.toJson(mapOf("code" to ErrorCode.INTERNAL.code, "detail" to e.javaClass.simpleName)))
            ErrorCode.INTERNAL.exit
        }
    }

    /** Uppercase, `-` and spaces removed, then 20 Crockford base32 characters; otherwise `usage` (nothing is sent). */
    fun normalize(code: String): String {
        val n = code.uppercase().filterNot { it == '-' || it == ' ' }
        if (!PAIR.matches(n)) throw ProtectException(ErrorCode.USAGE, "the pairing code is not XXXXX-XXXXX-XXXXX-XXXXX (Crockford base32)")
        return n
    }

    /** Appends `SENTOMARU_CI_CREDENTIAL_FILE=<path>` to `$GITHUB_ENV` (the path has no line break by construction). */
    private fun githubEnv(target: File, credential: File) {
        val path = credential.path
        if (path.any { it == '\n' || it == '\r' }) throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, "the credential path")
        try {
            Files.writeString(target.toPath(), "SENTOMARU_CI_CREDENTIAL_FILE=$path\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND)
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, "GITHUB_ENV (${e.javaClass.simpleName})")
        }
    }

    val HELP = """
        |usage: sentomaru ci login --scope ORG/APP/ENV [--pair CODE]
        |
        |Connects this CI job to the scope and saves a short credential for the next sentomaru commands of the job.
        |  --scope ORG/APP/ENV   the Sentomaru scope
        |  --pair CODE           the single-use pairing code of Console > Shield > Conectar CI, only on the first run
        |                        (harmless afterwards). Prefer SENTOMARU_CI_PAIR=CODE in the step env: an argument shows
        |                        in the process list.
        |
        |Address: SENTOMARU_API. Credential sources, in order:
        |  1. SENTOMARU_BUILDER_TOKEN (a CI key): nothing is exchanged and a pairing code is refused;
        |  2. the OIDC token of the platform, exchanged at POST /v1/auth/ci/token:
        |     SENTOMARU_OIDC_TOKEN when set (GitLab id_tokens, CircleCI `circleci run oidc get`, Jenkins OIDC plugin);
        |     GitHub Actions (permissions: id-token: write); Azure DevOps (SYSTEM_ACCESSTOKEN and
        |     SENTOMARU_AZURE_SERVICE_CONNECTION_ID); Bitbucket (a step with oidc: true).
        |The credential goes to SENTOMARU_CI_CREDENTIAL_FILE, else to sentomaru-ci-credential.json under RUNNER_TEMP,
        |AGENT_TEMPDIRECTORY, TMPDIR or /tmp (mode 0600); on GitHub Actions the path is added to GITHUB_ENV.
        |stdout: one line with the platform, the scope, paired or connected, and the expiry. Never the token or the code.
    """.trimMargin()
}
