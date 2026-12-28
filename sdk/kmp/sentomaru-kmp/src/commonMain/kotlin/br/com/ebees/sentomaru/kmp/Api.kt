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

    /**
     * Plano 44: the snapshot with the threat detectors as well (`hybrid-bridge-v1` `collectSignalsSnapshot` with `session`, `screen` and
     * `deviceThreat`). The default body is the two-argument call, so an implementation outside this module that does not override it collects
     * without the three; both clients of this module override it. See [SnapshotOptions].
     */
    suspend fun collectSignalsSnapshot(options: SnapshotOptions): SignalsSnapshot =
        collectSignalsSnapshot(options.rasp, options.expectedSignerDigests)

    /**
     * Plano 44 (`hybrid-bridge-v1` `markScreen`): marks the open screen ([screen]: `[a-z_]{1,32}`, else `ConfigurationError`). On Android its
     * touches then feed `overlay`, `injected_touch` and the BehaviorMonitor, and [secure] adds FLAG_SECURE; the app attaches its Activity with
     * `attachSentomaruScreens` (Android only). iOS has none of these detectors: the id is checked and nothing else happens. The default body
     * does nothing, so an implementation outside this module keeps compiling; both clients of this module override it.
     */
    suspend fun markScreen(screen: String, secure: Boolean = true) {}

    /** Plano 44: removes the mark [markScreen] set. */
    suspend fun unmarkScreen(screen: String) {}

    /**
     * Plano 44: loads the signed malware list `known_malware` reads (Android; ignored on iOS). [publicKey] is the X.509 SubjectPublicKeyInfo of
     * the list's signing key. An invalid, unsigned or older list is `ConfigurationError` and the held one stays.
     */
    suspend fun updateMalwareList(json: String, publicKey: ByteArray) {}
}

/** Plano 44: the only screen-id shape that may reach a log, the same on every layer. */
internal val SCREEN_ID = Regex("^[a-z_]{1,32}$")

/**
 * Plano 44: the options of [SentomaruClient.collectSignalsSnapshot]. [session] adds `location_mock` (Android) and `call_active` (Android and iOS);
 * [screen] adds `screen_capture` and `screen_shared` (on iOS `screen_capture` comes back `unsupported`; on Android it counts only with the SDK's
 * `ScreenShield` installed by the host); [deviceThreat] adds the Android threat detectors (`a11y_risk`, `overlay`, `ime_untrusted`,
 * `synthetic_input`, `known_malware`) and is ignored on iOS, which has none of them. Client-observed and evadable, never a verdict.
 */
data class SnapshotOptions(
    val rasp: Boolean = false,
    val expectedSignerDigests: List<String>? = null,
    val session: Boolean = false,
    val screen: Boolean = false,
    val deviceThreat: DeviceThreatSignals? = null,
    /**
     * kmp-api-v1 1.1 (w221-4, catalog 1.25.0): adds `native_hook_indicated` on iOS, an opt-in observe signal (never a verdict). Ignored on
     * Android, whose hybrid core does not collect it yet (the same as the React Native, Capacitor and Cordova layers).
     */
    val nativeHook: Boolean = false,
    /** Plan 44 (F1-6): adds `app_virtualized` (Android); iOS answers it `unsupported`. */
    val virtualized: Boolean = false,
)

/** Plano 44: the app's own package lists for the Android threat detectors. Package names stay in the app, never in a `detail`. */
data class DeviceThreatSignals(
    val riskyAccessibilityPackages: List<String> = emptyList(),
    val knownInputMethodPackages: List<String> = emptyList(),
)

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
