package br.com.ebees.sentomaru.protect

/** `sentomaru protect --help` / `-h`: the options `Options.parse` accepts, printed to stdout with exit code 0. */
object Help {
    val TEXT = """
        |usage: sentomaru protect --input FILE --profile FILE --out DIR [--dry-run] [--report FILE] [--json] [--sign MODE ...]
        |
        |  --input FILE      the artifact to protect: an .aab, an .apk or an .ipa
        |  --profile FILE    the protection profile (JSON)
        |  --out DIR         where the protected artifact is written
        |  --dry-run         plan only: read and check, write the report, change nothing and register nothing
        |  --report FILE     where the JSON report is written (never one of the inputs)
        |  --json            the report as JSON on stdout
        |  --sign MODE       none | keystore | openbao (an .apk needs keystore, openbao or none; none leaves the output unsigned)
        |
        |  --sign keystore   --keystore FILE --key-alias ALIAS
        |                    the passwords come only from the environment: SENTOMARU_KEYSTORE_PASSWORD, and
        |                    SENTOMARU_KEY_PASSWORD when the key has its own; never as arguments
        |  --sign openbao    --openbao-addr URL --openbao-role ROLE --openbao-key KEY --openbao-transit PATH
        |                    [--openbao-cacert FILE] [--openbao-audience AUD]
        |  --sign none       takes no signing option
        |
        |Registered runs read SENTOMARU_API and SENTOMARU_BUILDER_TOKEN from the environment; the token is never an argument.
        |Credential sources, in order: SENTOMARU_BUILDER_TOKEN (a CI key); the credential saved by `sentomaru ci login`
        |(SENTOMARU_CI_CREDENTIAL_FILE, same scope, at least 2 minutes left); the CI platform's OIDC token exchanged for a
        |short credential of the profile scope (POST /v1/auth/ci/token): SENTOMARU_OIDC_TOKEN, or the runner of GitHub
        |Actions (`id-token: write`), Azure DevOps or Bitbucket. GitLab, CircleCI and Jenkins pass SENTOMARU_OIDC_TOKEN.
        |Exit codes: 0 done; anything else is an error, named on stderr. --help and -h exit 0.
        |
        |Other commands: sentomaru --version | controls | verify | scope | policy | register | openbao-certificate
        |                declare | sbom | profile fetch | ci login | seal-ios | api-inventory   (each with --help)
    """.trimMargin()

    /** True when `--help` or `-h` is used as an option, not as the value of one (`--out -h` is a value). */
    fun requested(args: List<String>): Boolean {
        var i = 0
        while (i < args.size) {
            val a = args[i]
            if (a == "-h" || a == "--help") return true
            if (a in Options.VALUED_NAMES) i++
            i++
        }
        return false
    }
}
