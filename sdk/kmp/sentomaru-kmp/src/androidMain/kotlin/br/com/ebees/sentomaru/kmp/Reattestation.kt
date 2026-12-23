package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.sdk.ReattestationCompleted
import br.com.ebees.sentomaru.sdk.ReattestationNotNow
import br.com.ebees.sentomaru.sdk.ReattestationOutcome as NativeOutcome
import br.com.ebees.sentomaru.sdk.ReattestationRefused
import br.com.ebees.sentomaru.sdk.SentomaruReattestation
import java.time.Duration

/** The consumer's two reattestation routes (https, host inside `allowedHosts`) and the minimum interval (absent = the SDK default, 24 h). */
class AndroidReattestationConfig(val challengeUrl: String, val submitUrl: String, val minIntervalSeconds: Long? = null)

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
