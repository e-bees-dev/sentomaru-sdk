package br.com.ebees.sentomaru.kmp

import android.content.Context
import br.com.ebees.sentomaru.core.SentomaruError
import br.com.ebees.sentomaru.hybrid.EnrollmentTransport
import br.com.ebees.sentomaru.hybrid.ScreenMarks
import br.com.ebees.sentomaru.sdk.EnrollmentError
import br.com.ebees.sentomaru.sdk.SentomaruClient as NativeClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig as NativeConfig
import br.com.ebees.sentomaru.signals.SignalsCollector
import java.time.Duration
import java.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.withContext
import br.com.ebees.sentomaru.core.SentomaruException as NativeException
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge as NativeChallenge
import br.com.ebees.sentomaru.sdk.InstallationState as NativeState

actual class PlatformContext(val applicationContext: Context)

/**
 * Plano 44 (Android only): attaches the app's Activity to the screen marks `markScreen` sets; call it on the Activity's resume (again for
 * another Activity), and [detachSentomaruScreens] when it goes away. Marks made before apply when it attaches.
 */
fun attachSentomaruScreens(activity: android.app.Activity) = ScreenMarks.shared.attach(activity)

fun detachSentomaruScreens() = ScreenMarks.shared.detach()

actual fun createSentomaruClient(config: SentomaruConfig, context: PlatformContext): SentomaruClient {
    val native = mapErrors { NativeClient.initialize(context.applicationContext, config.toNative()) }
    return AndroidSentomaruClient(native, EnrollmentTransport(native.config.allowedHosts),
        signals = { SignalsCollector().snapshot(context.applicationContext).observations },
        snapshot = { o -> o.collector().snapshot(context.applicationContext) })
}

/**
 * Android only: the same client plus the reattestation routes (K8). `client as? ReattestationCapable` then answers E15. A route the native SDK
 * refuses (host outside the allowlist, not https, bad interval) is `ConfigurationError`.
 */
fun createSentomaruClient(config: SentomaruConfig, context: PlatformContext, reattestation: AndroidReattestationConfig): SentomaruClient {
    val native = mapErrors { NativeClient.initialize(context.applicationContext, config.toNative()) }
    return AndroidSentomaruClient(native, EnrollmentTransport(native.config.allowedHosts),
        signals = { SignalsCollector().snapshot(context.applicationContext).observations },
        snapshot = { o -> o.collector().snapshot(context.applicationContext) },
        reattestation = reattestation.toNative(native))
}

/**
 * The same collector the hybrid bridges build for `collectSignalsSnapshot` (SentomaruBridge.signalsCollector, not shared by source): defaults, plus the RASP
 * detectors, plus the app-integrity ones for a digest list. No deadline without RASP, so asking for the digests alone never turns a frozen signal into a timeout.
 */
internal fun signalsCollector(
    rasp: Boolean,
    expectedSignerDigests: List<String>?,
    session: Boolean = false,
    deviceThreat: DeviceThreatSignals? = null,
    screen: Boolean = false,
    virtualized: Boolean = false,
): SignalsCollector {
    // Plano 44: then session, the app's threat lists and screen, in the bridge's order, each with its budget when there is a deadline.
    val detectors = SignalsCollector.defaultDetectors() +
        (if (rasp) SignalsCollector.raspDetectors() else emptyList()) +
        (expectedSignerDigests?.let { SignalsCollector.appIntegrityDetectors(it) } ?: emptyList()) +
        (if (session) SignalsCollector.sessionDetectors() else emptyList()) +
        (deviceThreat?.let { SignalsCollector.deviceThreatDetectors(it.riskyAccessibilityPackages, it.knownInputMethodPackages) } ?: emptyList()) +
        (if (screen) SignalsCollector.screenDetectors() else emptyList()) +
        (if (virtualized) SignalsCollector.virtualDetectors() else emptyList())
    val deadline = when {
        !rasp -> null
        expectedSignerDigests != null -> SignalsCollector.RASP_DEADLINE_MS + SignalsCollector.APP_INTEGRITY_BUDGET_MS
        else -> SignalsCollector.RASP_DEADLINE_MS
    }?.let { if (session) it + SignalsCollector.SESSION_BUDGET_MS else it }
        ?.let { if (deviceThreat != null) it + SignalsCollector.DEVICE_THREAT_BUDGET_MS else it }
        ?.let { if (screen) it + SignalsCollector.SCREEN_BUDGET_MS else it }
        ?.let { if (virtualized) it + SignalsCollector.VIRTUAL_BUDGET_MS else it }
    return SignalsCollector(detectors = detectors, deadlineMs = deadline)
}

internal fun SnapshotOptions.collector() = signalsCollector(rasp, expectedSignerDigests, session, deviceThreat, screen, virtualized)

internal fun SentomaruConfig.toNative() = try {
    NativeConfig(organization, app, environment, allowedHosts, enrollmentUrl, Duration.ofDays(rotationGracePeriodDays.toLong()),
        null, renewalUrl, declaredEnforce, declaredInstallationResponse,
        wrapper = "kmp") // Plano 43, lacuna 8: `sdkModes.sdk` = `sentomaru_android+kmp`
} catch (_: IllegalArgumentException) {
    throw SentomaruException("ConfigurationError")
}

/** Native failures become the stable code; anything else is `ChannelError` (as in the hybrid bridges). */
internal inline fun <T> mapErrors(block: () -> T): T = try {
    block()
} catch (e: NativeException) {
    throw SentomaruException(e.error.code)
} catch (e: SentomaruException) {
    throw e
} catch (_: Exception) {
    throw SentomaruException("ChannelError")
}

/**
 * Delegates straight to the native Android SDK (no text bridge). One call at a time, in arrival order (the bridge's
 * single-thread executor), so `sign` renews and signs with nothing in between. Blocking work never runs on the caller.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class AndroidSentomaruClient(
    private val native: NativeClient,
    private val transport: EnrollmentTransport,
    private val signals: () -> List<br.com.ebees.sentomaru.signals.SignalObservation>,
    dispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1),
    private val snapshot: (SnapshotOptions) -> br.com.ebees.sentomaru.signals.SignalsSnapshot = { throw SentomaruException("ChannelError") },
    private val reattestation: br.com.ebees.sentomaru.sdk.SentomaruReattestation? = null,
    reattestDispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1),
) : SentomaruClient, ReattestationCapable {
    private val serial = dispatcher
    /** The reattestation holds Keystore, network and a retry wait: its own worker, never the one `sign` and the others wait on (as the bridge's reattestExecutor). */
    private val reattestSerial = reattestDispatcher

    private fun configured() = reattestation ?: throw SentomaruException("InvalidRequest:PARAMS") // not configured: the bridge's code

    override suspend fun reattestationDue(): Boolean = mapErrors { configured().due() }

    override suspend fun reattestIfDue(strongBox: Boolean): ReattestationOutcome = withContext(reattestSerial) {
        val r = configured()
        reattestMapped { r.reattestIfDue(strongBox) { transport.reattest(it) } }
    }

    override suspend fun reattest(strongBox: Boolean): ReattestationOutcome = withContext(reattestSerial) {
        val r = configured()
        reattestMapped { r.reattest(strongBox) { transport.reattest(it) } }
    }

    /** As the bridge's reattestationReplyOrError: a native failure is its code, an interrupt is `Cancelled`, anything else `ChannelError`. */
    private inline fun reattestMapped(block: () -> br.com.ebees.sentomaru.sdk.ReattestationOutcome): ReattestationOutcome = try {
        block().toCommon()
    } catch (e: NativeException) {
        throw SentomaruException(e.error.code)
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw SentomaruException("Cancelled")
    } catch (e: SentomaruException) {
        throw e
    } catch (_: Throwable) {
        throw SentomaruException("ChannelError")
    }

    private suspend fun <T> run(block: () -> T): T = withContext(serial) { mapErrors(block) }

    override suspend fun state(): InstallationState = run {
        when (native.state()) {
            NativeState.NotEnrolled -> InstallationState.NotEnrolled
            NativeState.EnrollmentRequired -> InstallationState.EnrollmentRequired
            NativeState.Enrolled -> InstallationState.Enrolled
            NativeState.KeyInvalidated -> InstallationState.KeyInvalidated
        }
    }

    /** The native Android type `require`s the shape (UUID, token, 32-byte attestation challenge) and throws IllegalArgumentException; iOS answers `InvalidRequest:PARAMS` for the same fault, so this layer does too. */
    private fun EnrollmentChallenge.toNative() = try {
        NativeChallenge(id, token, attestationChallenge, Instant.ofEpochMilli(expiresAtEpochMs))
    } catch (_: IllegalArgumentException) {
        throw SentomaruException("InvalidRequest:PARAMS")
    }

    private fun br.com.ebees.sentomaru.sdk.EnrollmentGrant.toCommon() =
        EnrollmentGrant(installationId, keyId, sessionId, hardwareStatus, attestationStatus)

    override suspend fun enroll(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant = run {
        native.enroll(challenge.toNative(), strongBox = false, requiresHardware = requiresHardware) { transport.send(it) }.toCommon()
    }

    override suspend fun rotate(challenge: EnrollmentChallenge, requiresHardware: Boolean): EnrollmentGrant = run {
        native.rotate(challenge.toNative(), strongBox = false, requiresHardware = requiresHardware) { transport.send(it) }.toCommon()
    }

    override suspend fun sign(method: String, targetUri: String, operation: String, body: ByteArray?, optionalHeaders: Map<String, String>): SignedMessage =
        run {
            // J-04r, as the bridge: renew first when due; a failure keeps the current grant and the request still goes out.
            try { native.renewIfDue { transport.renew(it) } } catch (_: NativeException) { }
            SignedMessage(native.sign(method, targetUri, operation, body ?: ByteArray(0), optionalHeaders).headers.toMap())
        }

    override suspend fun renewSession(expectedSessionId: String?): String = run {
        // The same refusals as the bridge's renewSession: backoff has its own code; "cannot renew at all" is PARAMS.
        val gate = native.renewalGate()
        if (gate.backingOff) throw NativeException(EnrollmentError.RenewalBackoff())
        if (!gate.canRenewNow) throw NativeException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
        // LIFE-02: both steps check the session of the answer under the client lock; another grant now = Cancelled.
        native.markGrantStale(expectedSessionId)
        native.renew(expectedSessionId) { transport.renew(it) }.sessionId
    }

    override suspend fun sessionId(): String? = run { native.sessionId() }

    override suspend fun reset() = run { native.reset() }

    override suspend fun collectSignals(): List<SignalObservation> = run {
        signals().map { SignalObservation(it.capabilityId, it.version, it.state.name.lowercase(), it.source, it.observedAt, it.detail) }
    }

    override suspend fun collectSignalsSnapshot(rasp: Boolean, expectedSignerDigests: List<String>?): SignalsSnapshot =
        collectSignalsSnapshot(SnapshotOptions(rasp, expectedSignerDigests))

    override suspend fun markScreen(screen: String, secure: Boolean) = screenCall("markScreen", mapOf("screen" to screen, "secure" to secure))
    override suspend fun unmarkScreen(screen: String) = screenCall("unmarkScreen", mapOf("screen" to screen))
    override suspend fun updateMalwareList(json: String, publicKey: ByteArray) =
        screenCall("updateMalwareList", mapOf("json" to json, "publicKey" to publicKey))

    /** Plano 44: the hybrid core's own rules and the shared marks the app's Activity is attached to; a refusal is the app's configuration. */
    private fun screenCall(method: String, args: Map<String, Any>) {
        ScreenMarks.screenCall(ScreenMarks.shared, method, { args[it] })!!
            .onFailure { throw SentomaruException("ConfigurationError") }
    }

    override suspend fun collectSignalsSnapshot(options: SnapshotOptions): SignalsSnapshot = run {
        val snap = try {
            snapshot(options)
        } catch (_: IllegalArgumentException) {
            throw SentomaruException("ConfigurationError")  // a signer list the SDK refuses is the app's configuration, never a signal state
        }
        SignalsSnapshot(snap.collectedAt, snap.durationMs,
            snap.observations.map { SignalObservation(it.capabilityId, it.version, it.state.name.lowercase(), it.source, it.observedAt, it.detail) })
    }
}
