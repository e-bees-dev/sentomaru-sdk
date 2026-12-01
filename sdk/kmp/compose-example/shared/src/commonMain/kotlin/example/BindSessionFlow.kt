package example

import br.com.ebees.sentomaru.kmp.EnrollmentChallenge
import br.com.ebees.sentomaru.kmp.InstallationState
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SignedMessage

/**
 * The operation name the consumer's backend maps to the Sentomaru scope operation `bind_session` (contracts/api/api-coverage-v1.md).
 * It travels as the `operation` argument of `sign`, so the signature covers it.
 */
const val BIND_SESSION_OPERATION = "bind_session"

/**
 * Minimal commonMain flow, the same code on Android and iOS: enroll when the installation is not enrolled, then sign the request that binds the
 * session. Uses only methods of `kmp-api-v1` (`state`, `enroll`, `sign`); the SDK renews an expired session before signing.
 *
 * What this does NOT do: the server side. The consumer's backend receives the signed request and asks Sentomaru to `evaluate` it with a server
 * adapter (contracts/sdk/server-adapter-v1.md); no client call of the KMP module does that. [challenge] comes from the consumer's backend
 * (an enrollment challenge issued for this installation). Nothing here was run against a device or a server.
 *
 * A `KeyInvalidated` installation is not enrolled here: `sign` reports the native SDK's own stable code, unchanged.
 */
suspend fun enrollAndBindSession(
    client: SentomaruClient,
    challenge: EnrollmentChallenge,
    bindUri: String,
    body: ByteArray? = null,
): SignedMessage {
    when (client.state()) {
        InstallationState.NotEnrolled, InstallationState.EnrollmentRequired -> client.enroll(challenge)
        InstallationState.Enrolled, InstallationState.KeyInvalidated -> Unit
    }
    return client.sign("POST", bindUri, BIND_SESSION_OPERATION, body)
}
