package br.com.ebees.sentomaru.kmp

/**
 * The reattestation of the native SDK (E15): Play Integrity and the Keystore on Android (K8), the App Attest assertion on iOS (kmp-api-v1 1.1,
 * w221-4, contract `reattestation-v1` 1.1). Still not part of [SentomaruClient] itself: common code asks `client as? ReattestationCapable`, and a
 * client created WITHOUT the routes ([AndroidReattestationConfig], `IosReattestationConfig`) answers `InvalidRequest:PARAMS` (the hybrid bridge's
 * code for "not configured"). Advisory: it tells what the server recorded, never an authorization.
 *
 * iOS differences (the native SDK's): no local wait, so [reattestationDue] is true once routes were given and [reattestIfDue] and [reattest]
 * are the same flow (the server's interval and daily ceiling answer [ReattestationOutcome.NotNow] `RATE_LIMITED`); `strongBox` is ignored; the
 * iOS SDK never answers `VERIFIER_UNAVAILABLE` or `NOT_DUE`.
 */
interface ReattestationCapable {
    /** Whether [reattestIfDue] would ask now. Never blocks. */
    suspend fun reattestationDue(): Boolean

    /** The flow when due; nothing is sent when it is not ([ReattestationOutcome.NotNow] with `NOT_DUE`). */
    suspend fun reattestIfDue(strongBox: Boolean = false): ReattestationOutcome

    /** The same flow ignoring the local wait: for a server challenge of kind `reattest`, where the server decided. */
    suspend fun reattest(strongBox: Boolean = false): ReattestationOutcome
}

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

    /**
     * Nothing to fix: try again after [retryAfterMs], never in a loop. [reason] is `RATE_LIMITED`, `VERIFIER_UNAVAILABLE`, `UNAVAILABLE` or `NOT_DUE`
     * (iOS: `RATE_LIMITED` or `UNAVAILABLE` only; [retryAfterMs] is 0 when the server gave no `Retry-After`).
     */
    class NotNow(val reason: String, val retryAfterMs: Long) : ReattestationOutcome

    /** The server refused; [code] is its JSON code, [status] the HTTP status (0 = refused locally, e.g. an expired challenge). */
    class Refused(val code: String, val status: Int) : ReattestationOutcome
}
