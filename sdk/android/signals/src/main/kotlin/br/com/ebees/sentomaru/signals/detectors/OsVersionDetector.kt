package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import br.com.ebees.sentomaru.signals.*
import java.time.Clock

class OsVersionDetector(
    private val clock: Clock = Clock.systemUTC(),
    private val env: PlatformEnvironment = AndroidPlatformEnvironment,
) : SignalDetector {
    override val capabilityId = "os_version"
    override val version = "1.0.0"
    override val budgetMs = 5L

    override fun detect(context: Context): SignalObservation {
        val now = clock.instant().toString()
        return try {
            val (sdkInt, release) = env.osVersion()
            val detail = mutableMapOf("sdk_int" to sdkInt.toString(), "release" to release)
            securityPatch()?.let { detail["security_patch"] = it }
            SignalObservation(
                capabilityId = capabilityId,
                version = version,
                state = SignalState.DETECTED,
                source = "client_observed",
                observedAt = now,
                detail = detail,
            )
        } catch (_: Exception) {
            SignalObservation(
                capabilityId = capabilityId,
                version = version,
                state = SignalState.ERROR,
                source = "client_observed",
                observedAt = now,
            )
        }
    }

    /**
     * #827: the Android security patch level, sent only as a plain date (yyyy-MM-dd), which the server compares with its list of
     * versions with known exploitation. A missing, odd or unreadable value is left out and never turns the signal into ERROR: the
     * version alone is still worth sending. Declared by the app like the rest of the signal.
     */
    private fun securityPatch(): String? = try {
        env.securityPatch()?.trim()?.takeIf { PATCH.matches(it) }
    } catch (_: Exception) {
        null
    }

    private companion object {
        val PATCH = Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
    }
}
