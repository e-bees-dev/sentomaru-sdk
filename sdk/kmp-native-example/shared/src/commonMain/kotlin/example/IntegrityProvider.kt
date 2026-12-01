package example

/**
 * The only thing shared code knows about Sentomaru. Each platform implements it over its NATIVE SDK
 * (Android: `br.com.ebees.sentomaru:sdk`; iOS: the Swift package `Sentomaru`), so there is no KMP artifact to publish.
 */
interface IntegrityProvider {
    /** The native `state()` and `sessionId()`; never throws: a native failure comes back as [IntegrityOutcome.Failed]. */
    suspend fun snapshot(): IntegrityOutcome
}

sealed class IntegrityOutcome {
    /** [state] is the native name: `NotEnrolled`, `EnrollmentRequired`, `Enrolled` or `KeyInvalidated`. */
    class Ok(val state: String, val sessionId: String?) : IntegrityOutcome()

    /** [code] is the STABLE code of the native SDK, passed on unchanged (e.g. `Unsupported:APP_ATTEST`, `NotInitialized`). */
    class Failed(val code: String) : IntegrityOutcome()
}

/** Text for a screen or a log line. Never includes a server body or a request value. */
fun describe(outcome: IntegrityOutcome): String = when (outcome) {
    is IntegrityOutcome.Ok -> "state=${outcome.state} session=${outcome.sessionId ?: "none"}"
    is IntegrityOutcome.Failed -> "error=${outcome.code}"
}
