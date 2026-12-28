@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.kmp.bridge.SentomaruKmpBridge
import br.com.ebees.sentomaru.kmp.bridge.SentomaruKmpGrant
import br.com.ebees.sentomaru.kmp.bridge.SentomaruKmpReattestation
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSNumber
import platform.Foundation.create
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned

actual class PlatformContext

/**
 * iOS: the native `initialize` is asynchronous, so the client initializes on its first call (a refused configuration
 * is `ConfigurationError` then, not here). One bridge per client; the facade keeps the calls in arrival order.
 */
actual fun createSentomaruClient(config: SentomaruConfig, context: PlatformContext): SentomaruClient =
    IosSentomaruClient(config, SentomaruKmpBridge())

/**
 * kmp-api-v1 1.1 (w221-4): the consumer's two reattestation routes (https, host inside `allowedHosts`) and the minimum interval. On iOS the
 * interval is checked (a positive integer) and not used: the native SDK keeps no local wait (see [ReattestationCapable]).
 */
class IosReattestationConfig(val challengeUrl: String, val submitUrl: String, val minIntervalSeconds: Long? = null)

/**
 * iOS: the same client plus the reattestation routes (App Attest assertion, contract `reattestation-v1` 1.1). `client as? ReattestationCapable`
 * then answers; a route the native SDK refuses is `ConfigurationError` on the first call (the native `initialize` is asynchronous).
 */
fun createSentomaruClient(config: SentomaruConfig, context: PlatformContext, reattestation: IosReattestationConfig): SentomaruClient =
    IosSentomaruClient(config, SentomaruKmpBridge(), reattestation)

/**
 * Every iOS client is [ReattestationCapable] (one class for both factories, as on Android): without [reattestation] the three calls answer
 * `InvalidRequest:PARAMS`, the core's code for "not configured".
 */
internal class IosSentomaruClient(
    private val config: SentomaruConfig,
    private val bridge: SentomaruKmpBridge,
    private val reattestation: IosReattestationConfig? = null,
) : SentomaruClient, ReattestationCapable {
    private val initLock = Mutex()
    private var initialized = false

    private suspend fun ready() {
        if (initialized) return
        initLock.withLock {
            if (initialized) return
            suspendCoroutine<Unit> { cont ->
                val done: (NSError?) -> Unit = { error -> if (error == null) cont.resume(Unit) else cont.resumeWithException(error.toException()) }
                val routes = reattestation
                if (routes == null) {
                    bridge.initializeWithOrganization(
                        config.organization, config.app, config.environment, config.allowedHosts.toList(), config.enrollmentUrl,
                        config.rotationGracePeriodDays.toLong(), config.renewalUrl, config.declaredEnforce, config.declaredInstallationResponse, done,
                    )
                } else {
                    bridge.initializeWithOrganization(
                        config.organization, config.app, config.environment, config.allowedHosts.toList(), config.enrollmentUrl,
                        config.rotationGracePeriodDays.toLong(), config.renewalUrl, config.declaredEnforce, config.declaredInstallationResponse,
                        routes.challengeUrl, routes.submitUrl, routes.minIntervalSeconds?.let { NSNumber(longLong = it) }, done,
                    )
                }
            }
            initialized = true
        }
    }

    private suspend fun <T : Any> call(block: ((T?, NSError?) -> Unit) -> Unit): T? {
        ready()
        return suspendCoroutine { cont ->
            block { value, error ->
                if (error != null) cont.resumeWithException(error.toException())
                else cont.resume(value)
            }
        }
    }

    // kmp-api-v1 1.1 (w221-4): the facade's reattestation (`SentomaruKmpReattestation`, the contract's `reattestationReply`, typed).
    // `strongBox` is Android only and ignored.

    override suspend fun reattestationDue(): Boolean {
        ready()
        return suspendCoroutine { cont ->
            bridge.reattestationDueWithCompletion { due, error ->
                if (error != null) cont.resumeWithException(error.toException()) else cont.resume(due)
            }
        }
    }

    override suspend fun reattestIfDue(strongBox: Boolean): ReattestationOutcome =
        (call<SentomaruKmpReattestation> { done -> bridge.reattestIfDueWithCompletion { v, e -> done(v, e) } } ?: throw SentomaruException("ChannelError")).toCommon()

    override suspend fun reattest(strongBox: Boolean): ReattestationOutcome =
        (call<SentomaruKmpReattestation> { done -> bridge.reattestWithCompletion { v, e -> done(v, e) } } ?: throw SentomaruException("ChannelError")).toCommon()

    override suspend fun state(): InstallationState {
        val name: String? = call { done -> bridge.stateWithCompletion { v, e -> done(v, e) } }
        return InstallationState.entries.firstOrNull { it.name == name } ?: throw SentomaruException("ChannelError")
    }

    private fun SentomaruKmpGrant.toCommon() = EnrollmentGrant(installationId(), keyId(), sessionId(), hardwareStatus(), attestationStatus())

    override suspend fun enroll(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant {
        val grant: SentomaruKmpGrant? = call { done ->
            bridge.enrollWithChallengeId(challenge.id, challenge.token, challenge.attestationChallenge.toNSData(), challenge.expiresAtEpochMs,
                requiresHardware) { v, e -> done(v, e) }
        }
        return grant?.toCommon() ?: throw SentomaruException("ChannelError")
    }

    override suspend fun rotate(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant {
        val grant: SentomaruKmpGrant? = call { done ->
            bridge.rotateWithChallengeId(challenge.id, challenge.token, challenge.attestationChallenge.toNSData(), challenge.expiresAtEpochMs,
                requiresHardware) { v, e -> done(v, e) }
        }
        return grant?.toCommon() ?: throw SentomaruException("ChannelError")
    }

    @Suppress("UNCHECKED_CAST")
    override suspend fun sign(method: String, targetUri: String, operation: String, body: ByteArray?, optionalHeaders: Map<String, String>): SignedMessage {
        val headers: Map<Any?, *>? = call { done ->
            bridge.signWithMethod(method, targetUri, operation, body?.toNSData(), optionalHeaders as Map<Any?, *>) { v, e -> done(v, e) }
        }
        return SignedMessage(headers?.entries?.associate { it.key as String to it.value as String } ?: throw SentomaruException("ChannelError"))
    }

    override suspend fun renewSession(expectedSessionId: String?): String {
        val id: String? = call { done -> bridge.renewSessionWithExpectedSessionId(expectedSessionId) { v, e -> done(v, e) } }
        return id ?: throw SentomaruException("ChannelError")
    }

    override suspend fun sessionId(): String? = call { done -> bridge.sessionIdWithCompletion { v, e -> done(v, e) } }

    override suspend fun reset() {
        ready()
        suspendCoroutine<Unit> { cont ->
            bridge.resetWithCompletion { error -> if (error == null) cont.resume(Unit) else cont.resumeWithException(error.toException()) }
        }
    }

    @Suppress("UNCHECKED_CAST")
    override suspend fun collectSignals(): List<SignalObservation> {
        ready()
        val signals: List<*> = call { done -> bridge.collectSignalsWithCompletion { v, e -> done(v, e) } } ?: throw SentomaruException("ChannelError")
        return signals.map {
            it as br.com.ebees.sentomaru.kmp.bridge.SentomaruKmpSignal
            SignalObservation(it.capabilityId(), it.version(), it.state(), it.source(), it.observedAt(),
                (it.data() as Map<Any?, *>).entries.associate { e -> e.key as String to e.value as String })
        }
    }

    @Suppress("UNCHECKED_CAST")
    /** Plano 44: iOS has no screen-mark detector; the id is checked as on Android and nothing else happens. */
    override suspend fun markScreen(screen: String, secure: Boolean) {
        if (!SCREEN_ID.matches(screen)) throw SentomaruException("ConfigurationError")
    }

    override suspend fun unmarkScreen(screen: String) {}

    /** Plano 44: no `known_malware` on iOS; the list is not read. */
    override suspend fun updateMalwareList(json: String, publicKey: ByteArray) {}

    override suspend fun collectSignalsSnapshot(rasp: Boolean, expectedSignerDigests: List<String>?): SignalsSnapshot =
        collectSignalsSnapshot(SnapshotOptions(rasp, expectedSignerDigests))

    /**
     * Plano 44: `session` and `screen` go to the iOS core; `deviceThreat` is Android-only (no such detectors on iOS) and is not sent.
     * kmp-api-v1 1.1 (w221-4): `nativeHook` adds `native_hook_indicated` (opt-in, observe only).
     */
    override suspend fun collectSignalsSnapshot(options: SnapshotOptions): SignalsSnapshot {
        ready()
        val snap: br.com.ebees.sentomaru.kmp.bridge.SentomaruKmpSnapshot = call { done ->
            bridge.collectSignalsSnapshotWithRasp(options.rasp, options.expectedSignerDigests, options.session, options.screen, options.nativeHook, options.virtualized) { v, e ->
                done(v, e)
            }
        } ?: throw SentomaruException("ChannelError")
        return SignalsSnapshot(snap.collectedAt(), snap.durationMs(), (snap.observations() as List<*>).map {
            it as br.com.ebees.sentomaru.kmp.bridge.SentomaruKmpSignal
            SignalObservation(it.capabilityId(), it.version(), it.state(), it.source(), it.observedAt(),
                (it.data() as Map<Any?, *>).entries.associate { e -> e.key as String to e.value as String })
        })
    }
}

/**
 * The facade's typed reply as the common outcome. A member the contract always sends that is missing (a `completed` without its states, an
 * unknown `outcome`) is `ChannelError`, never an outcome with invented values.
 */
internal fun SentomaruKmpReattestation.toCommon(): ReattestationOutcome = when (outcome()) {
    "completed" -> ReattestationOutcome.Completed(
        installationId() ?: throw SentomaruException("ChannelError"), challengeId() ?: throw SentomaruException("ChannelError"),
        reattestedAt() ?: throw SentomaruException("ChannelError"), hardwareStatus() ?: throw SentomaruException("ChannelError"),
        attestationStatus() ?: throw SentomaruException("ChannelError"), attestationReason(),
        buildMatchState() ?: throw SentomaruException("ChannelError"), buildMatchReason(),
        appIdentityState() ?: throw SentomaruException("ChannelError"), appIdentityReason(), replayed(),
    )
    "notNow" -> ReattestationOutcome.NotNow(reason() ?: throw SentomaruException("ChannelError"), retryAfterMs())
    "refused" -> ReattestationOutcome.Refused(code() ?: throw SentomaruException("ChannelError"), status().toInt())
    else -> throw SentomaruException("ChannelError")
}

/** The facade's `NSError.localizedDescription` is the stable code. */
internal fun NSError.toException() = SentomaruException(localizedDescription)

internal fun ByteArray.toNSData(): NSData = if (isEmpty()) NSData() else usePinned { NSData.create(bytes = it.addressOf(0), length = size.toULong()) }
