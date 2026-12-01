package br.com.ebees.sentomaru.kmp

/**
 * Common API of the Sentomaru KMP module (contract: contracts/sdk/kmp-api-v1.md). Only what is symmetric between the
 * Android and iOS native SDKs; Android-only capabilities (reattestation, sealed assets, StrongBox, `reenrollmentReason`)
 * are NOT here. Adds no method, default or retry to the native SDK (hybrid-bridge-v1 rule).
 */
interface SentomaruClient {
    suspend fun state(): InstallationState
    suspend fun enroll(challenge: EnrollmentChallenge, requiresHardware: Boolean = false): EnrollmentGrant
    suspend fun rotate(challenge: EnrollmentChallenge, requiresHardware: Boolean = false): EnrollmentGrant

    /** Signs a request. Renews the session first when it is due (a renewal failure keeps the grant), then signs. */
    suspend fun sign(
        method: String,
        targetUri: String,
        operation: String,
        body: ByteArray? = null,
        optionalHeaders: Map<String, String> = emptyMap(),
    ): SignedMessage

    /**
     * Renews the session now (once) and returns the new session id. [expectedSessionId] (optional) is the session of the
     * request the consumer answered `session-expired` about: when the grant is another one now (logout, account
     * switch) nothing is marked or renewed and the call fails with `Cancelled`.
     */
    suspend fun renewSession(expectedSessionId: String? = null): String
    suspend fun sessionId(): String?
    suspend fun reset()
    suspend fun collectSignals(): List<SignalObservation>

    /**
     * The signals snapshot with its own collection time and duration (`hybrid-bridge-v1` `collectSignalsSnapshot`). [rasp] adds the opt-in RASP detectors;
     * [expectedSignerDigests] (lowercase SHA-256 hex of the expected signing certificates) adds the app-integrity ones. A digest the native SDK refuses
     * is `ConfigurationError`. Android collects both; **iOS has no such checks**: with either argument the Android-only ids come back `unsupported`
     * (the digests are never read), so the app-signer mismatch can only be provoked on Android. Client-observed and evadable, never a verdict.
     */
    suspend fun collectSignalsSnapshot(rasp: Boolean = false, expectedSignerDigests: List<String>? = null): SignalsSnapshot
}

/** Android: the application Context. iOS (K3): an empty object. */
expect class PlatformContext

/**
 * One client per scope in the process (the native SDK's rule). Validation of [config] is the native one. On Android this runs the native
 * `initialize` on the CALLING thread (the hybrid bridge runs it on its executor): create the client off the main thread, as with any code that
 * may touch the Keystore or storage. A configuration the SDK refuses is `ConfigurationError` at creation on Android and on the first call on iOS.
 */
expect fun createSentomaruClient(config: SentomaruConfig, context: PlatformContext): SentomaruClient

/** Mirrors the native `SentomaruConfig` (symmetric fields only). Validation (https, closed host list, scope slugs) is native. */
class SentomaruConfig(
    val organization: String,
    val app: String,
    val environment: String,
    val allowedHosts: Set<String>,
    val enrollmentUrl: String,
    val rotationGracePeriodDays: Int = 7,
    val renewalUrl: String? = null,
    val declaredEnforce: Boolean = false,
    val declaredInstallationResponse: Boolean = false,
)

enum class InstallationState { NotEnrolled, EnrollmentRequired, Enrolled, KeyInvalidated }

/** [expiresAtEpochMs] and [attestationChallenge] as the server issued them; the native SDK validates them. */
class EnrollmentChallenge(val id: String, val token: String, val attestationChallenge: ByteArray, val expiresAtEpochMs: Long)

class EnrollmentGrant(
    val installationId: String,
    val keyId: String,
    val sessionId: String,
    val hardwareStatus: String,
    val attestationStatus: String,
)

/** The headers to put on the request (signature included). */
class SignedMessage(val headers: Map<String, String>)

class SignalObservation(
    val capabilityId: String,
    val version: String,
    /** `detected`, `not_detected`, `unknown`, `unsupported`, `error` or `stale`. */
    val state: String,
    val source: String,
    val observedAt: String,
    val data: Map<String, String>,
)

/** [collectedAt] is the instant the native SDK reports (ISO-8601 on Android, converted by the bridge on iOS); [durationMs] the collection time. */
class SignalsSnapshot(val collectedAt: String, val durationMs: Long, val observations: List<SignalObservation>)

/**
 * [code] is the STABLE code of the native SDK (e.g. `NotEnrolled`, `Unsupported:APP_ATTEST`, `ServerRejected:SUSPENDED`,
 * `InvalidRequest:PARAMS`) or of this layer (`ConfigurationError`, `ChannelError`). Never a server body or a request value.
 */
class SentomaruException(val code: String) : RuntimeException(code)
