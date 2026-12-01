package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.sdk.ReattestationCompleted
import br.com.ebees.sentomaru.sdk.ReattestationNotNow
import br.com.ebees.sentomaru.sdk.ReattestationOutcome as NativeOutcome
import br.com.ebees.sentomaru.sdk.ReattestationRefused
import br.com.ebees.sentomaru.sdk.SentomaruReattestation
import java.time.Duration

/**
 * Android only (Play Integrity / Keystore): the reattestation of the native SDK (E15). Not in the common API, because iOS has nothing to
 * reattest (kmp-api-v1). Common code asks `client as? ReattestationCapable`; a client created WITHOUT [AndroidReattestationConfig] answers
 * `InvalidRequest:PARAMS` (the same code the hybrid bridge gives for "not configured"). Advisory: it tells what the server recorded, never an authorization.
 */
interface ReattestationCapable {
    /** Whether [reattestIfDue] would ask now. Never blocks. */
    suspend fun reattestationDue(): Boolean

    /** The flow when due; nothing is sent when it is not ([ReattestationOutcome.NotNow] with `NOT_DUE`). */
    suspend fun reattestIfDue(strongBox: Boolean = false): ReattestationOutcome

    /** The same flow ignoring the local wait: for a server challenge of kind `reattest`, where the server decided. */
    suspend fun reattest(strongBox: Boolean = false): ReattestationOutcome
}

/** The consumer's two reattestation routes (https, host inside `allowedHosts`) and the minimum interval (absent = the SDK default, 24 h). */
class AndroidReattestationConfig(val challengeUrl: String, val submitUrl: String, val minIntervalSeconds: Long? = null)

sealed interface ReattestationOutcome {
    /** The server's record. Statuses are the server's own words, unchanged. */
    class Completed(
        val installationId: String,
        val challengeId: String,
        val reattestedAt: String,
        val hardwareStatus: String,
        val attestationStatus: String,
        val attestationReason: String?,
        val buildMatchState: String,
        val buildMatchReason: String?,
        val appIdentityState: String,
        val appIdentityReason: String?,
        val replayed: Boolean,
    ) : ReattestationOutcome

    /** Nothing to fix: try again after [retryAfterMs], never in a loop. [reason] is `RATE_LIMITED`, `VERIFIER_UNAVAILABLE`, `UNAVAILABLE` or `NOT_DUE`. */
    class NotNow(val reason: String, val retryAfterMs: Long) : ReattestationOutcome

    /** The server refused; [code] is its JSON code, [status] the HTTP status (0 = refused locally, e.g. an expired challenge). */
    class Refused(val code: String, val status: Int) : ReattestationOutcome
}

internal fun NativeOutcome.toCommon(): ReattestationOutcome = when (this) {
    is ReattestationCompleted -> result.let {
        ReattestationOutcome.Completed(it.installationId, it.challengeId, it.reattestedAt.toString(), it.hardwareStatus, it.attestationStatus,
            it.attestationReason, it.buildMatchState, it.buildMatchReason, it.appIdentityState, it.appIdentityReason, it.replayed)
    }
    is ReattestationNotNow -> ReattestationOutcome.NotNow(reason.name, retryAfter.toMillis())
    is ReattestationRefused -> ReattestationOutcome.Refused(code, status)
}

internal fun AndroidReattestationConfig.toNative(client: br.com.ebees.sentomaru.sdk.SentomaruClient): SentomaruReattestation = try {
    SentomaruReattestation(client, challengeUrl, submitUrl, minIntervalSeconds?.let(Duration::ofSeconds) ?: SentomaruReattestation.DEFAULT_MIN_INTERVAL)
} catch (_: Exception) {
    throw SentomaruException("ConfigurationError") // host outside the allowlist, not https, non-positive interval
}
