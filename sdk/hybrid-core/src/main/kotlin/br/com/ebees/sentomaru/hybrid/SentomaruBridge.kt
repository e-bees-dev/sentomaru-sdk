package br.com.ebees.sentomaru.hybrid

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.fragment.app.FragmentActivity
import br.com.ebees.sentomaru.core.SentomaruError
import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.core.SignedMessage
import br.com.ebees.sentomaru.sdk.*
import br.com.ebees.sentomaru.signals.AndroidPlatformEnvironment
import br.com.ebees.sentomaru.signals.CodeDigestCache
import br.com.ebees.sentomaru.signals.PlatformEnvironment
import br.com.ebees.sentomaru.signals.SentomaruServerResponseEvent
import br.com.ebees.sentomaru.signals.SentomaruSignalEvent
import br.com.ebees.sentomaru.signals.SentomaruSignalEvents
import br.com.ebees.sentomaru.signals.SignalsCollector
import br.com.ebees.sentomaru.signals.SignalsSnapshot
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors

/** One call of the hybrid bridge (contracts/sdk/hybrid-bridge-v1.json): a method name and its named arguments. */
interface BridgeCall {
    val method: String
    fun <T> argument(key: String): T?
}

/** The answer to one [BridgeCall]: exactly one of these is called, always on the main looper. */
interface BridgeResult {
    fun success(value: Any?)
    fun error(code: String, message: String?, details: Any?)
    fun notImplemented()
}

/** Plan 44: the app's own lists for `deviceThreatDetectors`; package names stay in the app, never in a `detail`. */
data class DeviceThreatOptions(val riskyAccessibilityPackages: List<String>, val knownInputMethodPackages: List<String>)

/** D-15c: where the collectors of `collectSignalsSnapshot` get the events instance, only while the app listens. */
fun interface SignalEventFeed {
    fun current(): SentomaruSignalEvents?
}

/**
 * D-14b for the non-Flutter hybrid layers (React Native, Capacitor, Cordova): the native reader of `sentomaru
 * protect`'s sealed assets (contracts/devsecops/cli-v1.md, asset-encryption). Flutter keeps its own dispatcher
 * (`sentomaru_flutter`'s `SentomaruFlutterSealed`), which also translates the pubspec asset key into the canonical
 * path; the other layers have no such bundler step, so the `key` a layer forwards already IS the canonical path
 * (`assets/...`) that [bytes]/[string] expect, unchanged. A layer that wires none of this answers
 * `sealedConfigure`/`sealedLoad`/`sealedString` with `ConfigurationError`, never a crash and never `NotImplemented`
 * (the contract does list the method).
 */
interface SealedReader {
    fun configure(allowPlainFallback: Boolean, plainStringsKey: String?)
    fun bytes(key: String): ByteArray
    fun string(key: String): String?
}

/**
 * A [SealedReader] call failed with this stable bridge error code (contracts/sdk/hybrid-bridge-v1.json:
 * `ChannelError`, `AssetNotFound`, `InvalidArgument`). The reader throws this instead of the SDK's own
 * `SentomaruSealedException` so that this file never imports `sdk/android/sealed`; the layer that wires a real
 * reader (the only place that does) catches the SDK's exception and rethrows it as this one.
 */
class SealedReadError(val code: String, message: String) : Exception(message)

/**
 * D-22a1: the native side of the bridge, shared by the Flutter plugin and the hybrid layers (React Native, Capacitor,
 * MAUI). Moved from `SentomaruFlutterPlugin` without a change of behaviour: the layer only turns its framework's call
 * and reply into [BridgeCall] and [BridgeResult]. Purely cryptographic background execution; strictly no biometric
 * prompts (Decision E4 / FLT-8).
 */
class SentomaruBridge(
    private val feed: SignalEventFeed,
    private val sealed: SealedReader? = null,
    /** Plan 44: the marks `markScreen`/`unmarkScreen` set; the layer attaches its Activity to the same instance. */
    private val screens: ScreenMarks = ScreenMarks.shared,
    /** #840: the foreground activity the transaction prompt and confirmation screen need; null = none (`Transaction:UNAVAILABLE`). */
    private val activity: () -> FragmentActivity? = { null },
    /**
     * w221-4: the host's foreground activity of any kind; a layer whose host may not be a [FragmentActivity] (Cordova) passes it so
     * that `txSign`/`txConfirmAndSign` answer `NoActivity` ("not a FragmentActivity") instead of `Transaction:UNAVAILABLE`.
     */
    private val hostActivity: () -> android.app.Activity? = { null },
) {
    /** The application context the layer attached; null while detached (`NoActivity`). */
    @Volatile var context: Context? = null

    /**
     * Review R of the D-12e: the client, its transport and its reattestation are replaced together by `initialize` and
     * read together by every handler (one volatile snapshot), so a handler never mixes a new client with an old
     * transport or reattestation.
     */
    private class Native(val client: SentomaruClient, val transport: EnrollmentTransport, val reattestation: SentomaruReattestation?)

    @Volatile private var native: Native? = null
    /** Set by the first accepted `initialize`, read and (if still null) written only on [executor]: see [InitializeSecurityLock]. */
    @Volatile private var securityLock: InitializeSecurityLock? = null

    /** D-26 (Flutter): the initialized client, for the layer's own Flutter-only methods; null before `initialize`. */
    val client: SentomaruClient? get() = native?.client
    private val executor = Executors.newSingleThreadExecutor()
    /**
     * D-12e: the reattestation runs on its own worker thread, never the main thread nor [executor]: a flow can hold
     * the Keystore, two network calls and a retry wait of up to 30 s, and `sign` must not queue behind it. The native
     * client is thread-safe (its calls are synchronized); one reattestation at a time (the SDK's flow lock).
     */
    private val reattestExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    /** #840: the Android-only extensions of the contract (`androidExtensions`): transaction signature and offline chain. */
    private val transaction = HybridTransaction({ native?.client?.let { AndroidHybridTransactionPort(it, activity, hostActivity) } }, { mainHandler.post(it) })
    private val offline = HybridOffline({
        val c = native?.client
        val ctx = context
        if (c != null && ctx != null) HybridOffline.sdkPort(ctx, c) else null
    }, { mainHandler.post(it) })

    /** Every method of the contract except the framework-specific one (`scaffoldInfo`). The sealed reader (`sealed*`)
     * answers `ConfigurationError` when the layer wired none: see [SealedReader]. */
    fun onMethodCall(call: BridgeCall, result: BridgeResult) {
        when (call.method) {
            "initialize" -> handleInitialize(call, result)
            "state" -> handleState(result)
            "reenrollmentReason" -> handleReenrollmentReason(result)
            "enroll" -> handleEnroll(call, result)
            "rotate" -> handleRotate(call, result)
            "sign" -> handleSign(call, result)
            "reset" -> handleReset(result)
            "collectSignals" -> handleCollectSignals(result)
            "collectSignalsSnapshot" -> handleCollectSignalsSnapshot(call, result)
            "sessionId" -> handleSessionId(result)
            "renewSession" -> handleRenewSession(call, result)
            "reattestationDue" -> handleReattestationDue(result)
            "reattestIfDue" -> handleReattestIfDue(call, result, ignoreLocalWait = false)
            "reattest" -> handleReattestIfDue(call, result, ignoreLocalWait = true)
            "sealedConfigure" -> handleSealedConfigure(call, result)
            "sealedLoad" -> handleSealedLoad(call, result)
            "sealedString" -> handleSealedString(call, result)
            "markScreen", "unmarkScreen", "updateMalwareList" ->
                ScreenMarks.screenCall(screens, call.method, { call.argument<Any>(it) })!!.fold(
                    { replySuccess(result, null) }, { replyError(result, PluginConfig.ERROR_CODE, it.message, null) })
            else -> when {
                transaction.handles(call.method) -> transaction.onMethodCall(call, result)
                offline.handles(call.method) -> offline.onMethodCall(call, result)
                else -> result.notImplemented()
            }
        }
    }

    /** On detach: stops the workers. A reattestation in flight is interrupted (the SDK turns it into `Cancelled`). */
    fun shutdown() {
        context = null
        executor.shutdown()
        transaction.shutdown()
        offline.shutdown()
        // Review R of the D-12e: interrupt a reattestation in flight (the SDK turns the interrupt into `Cancelled` and
        // deletes its key). Its reply, if any, is still posted to the main looper after the detach; Flutter drops a
        // reply for a detached engine, so nothing reaches Dart.
        reattestExecutor.shutdownNow()
    }

    private fun handleInitialize(call: BridgeCall, result: BridgeResult) {
        val ctx = context ?: run {
            replyError(result, "NoActivity", "Plugin context is detached", null)
            return
        }
        executor.execute {
            try {
                val config = PluginConfig.parse(call.argument<Any>("organization"), call.argument<Any>("app"),
                    call.argument<Any>("environment"), call.argument<Any>("enrollmentUrl"),
                    call.argument<Any>("allowedHosts"), call.argument<Any>("rotationGracePeriodDays"),
                    call.argument<Any>("playIntegrityCloudProjectNumber"), call.argument<Any>("renewalUrl"),
                    call.argument<Any>("declaredEnforce"), call.argument<Any>("declaredInstallationResponse"),
                    call.argument<Any>("sdkWrapper"))
                val lock = securityLock
                if (lock != null && !lock.allows(config)) {
                    replyError(result, PluginConfig.ERROR_CODE, "Invalid or missing Sentomaru configuration", null)
                    return@execute
                }
                val reattest = PluginConfig.parseReattestation(call.argument<Any>("reattestationChallengeUrl"),
                    call.argument<Any>("reattestationSubmitUrl"), call.argument<Any>("reattestationMinIntervalSeconds"))
                val c = SentomaruClient.initialize(ctx, config)
                // D-12e: built before anything is kept, so a refused route leaves the plugin as it was.
                val r = reattest?.let { PluginConfig.reattestation(c, it) }
                native = Native(c, EnrollmentTransport(config.allowedHosts), r)
                if (lock == null) securityLock = InitializeSecurityLock(config)
                replySuccess(result, null)
            } catch (e: PluginConfig.Invalid) {
                replyError(result, PluginConfig.ERROR_CODE, "Invalid or missing Sentomaru configuration", null)
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native initialize failed", null)
            }
        }
    }

    private fun handleState(result: BridgeResult) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                replySuccess(result, c.state().name)
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    /** D-04b: [ReenrollmentReason] name (`APP_UPDATED`) or null; never re-enrolls by itself. */
    private fun handleReenrollmentReason(result: BridgeResult) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                replySuccess(result, reenrollmentReply(c))
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    private fun handleEnroll(call: BridgeCall, result: BridgeResult) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                val challengeMap = call.argument<Map<String, Any>>("challenge")
                    ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
                val strongBox = call.argument<Boolean>("strongBox") ?: false
                val requiresHardware = call.argument<Boolean>("requiresHardware") ?: false

                val challenge = parseChallenge(challengeMap)
                val grant = c.enroll(challenge, strongBox = strongBox, requiresHardware = requiresHardware) { signed ->
                    n.transport.send(signed)
                }

                val grantMap = mapOf(
                    "installationId" to grant.installationId,
                    "keyId" to grant.keyId,
                    "sessionId" to grant.sessionId,
                    "hardwareStatus" to grant.hardwareStatus,
                    "attestationStatus" to grant.attestationStatus
                )
                replySuccess(result, grantMap)
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error, n.transport.lastAttestationReason), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error ${e.javaClass.simpleName}", null)
            }
        }
    }

    private fun handleRotate(call: BridgeCall, result: BridgeResult) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                val challengeMap = call.argument<Map<String, Any>>("challenge")
                    ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
                val strongBox = call.argument<Boolean>("strongBox") ?: false
                val requiresHardware = call.argument<Boolean>("requiresHardware") ?: false

                val challenge = parseChallenge(challengeMap)
                val grant = c.rotate(challenge, strongBox = strongBox, requiresHardware = requiresHardware) { signed ->
                    n.transport.send(signed)
                }

                val grantMap = mapOf(
                    "installationId" to grant.installationId,
                    "keyId" to grant.keyId,
                    "sessionId" to grant.sessionId,
                    "hardwareStatus" to grant.hardwareStatus,
                    "attestationStatus" to grant.attestationStatus
                )
                replySuccess(result, grantMap)
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error, n.transport.lastAttestationReason), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error ${e.javaClass.simpleName}", null)
            }
        }
    }

    private fun handleSign(call: BridgeCall, result: BridgeResult) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                val method = call.argument<String>("method")
                    ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.METHOD))
                val targetUri = call.argument<String>("targetUri")
                    ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.TARGET_URI))
                val operation = call.argument<String>("operation")
                    ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.HEADER_VALUE))
                val body = call.argument<ByteArray>("body") ?: ByteArray(0)
                // J-01f2: optional covered headers (signals, operation id), signed by the core like the base ones.
                // Review R5: no unchecked cast; anything but string keys and values is a typed refusal.
                val raw = call.argument<Map<*, *>>("optional") ?: emptyMap<Any, Any>()
                val optional = raw.entries.associate { (key, value) ->
                    if (key !is String || value !is String)
                        throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.HEADER_VALUE))
                    key to value
                }

                // J-04r: renew a grant near its lifetime before signing; a failure keeps the current grant (the
                // request still goes out and the server decides) and the SDK backs off.
                try { c.renewIfDue { n.transport.renew(it) } } catch (_: SentomaruException) { }
                val signed = c.sign(method, targetUri, operation, body, optional)
                replySuccess(result, signed.headers.toMap())
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    /** J-04r: the consumer answered `session-expired`: renew now (once) and return the new session id. */
    private fun handleRenewSession(call: BridgeCall, result: BridgeResult) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val c = n.client
        // LIFE-02: the session of the request the `session-expired` answered (optional). When the grant is another one
        // now (logout, account switch) nothing is marked or renewed: the call answers `Cancelled`.
        val expectedSessionId = call.argument<String>("expectedSessionId")
        executor.execute {
            try {
                // The backoff after a failed renewal applies here too (review of #166): 5 s after a suspension, else
                // 60 s. A refusal for backoff has its own code (RenewalBackoff), apart from "cannot renew" (PARAMS),
                // and carries the code of the failure that started the backoff in details (0.9.2): the silent renewal
                // of sign may have been the one that failed, so the app still tells a suspension from a transient error.
                // One snapshot (review of #184): decision and code come from the same instant under the client lock.
                renewalRefusalReply(c.renewalGate())?.let { refusal ->
                    replyError(result, refusal.code, refusal.code, refusal.details)
                    return@execute
                }
                replySuccess(result, renewForSession(c, expectedSessionId) { n.transport.renew(it) }.sessionId)
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    private fun handleReset(result: BridgeResult) {
        val n = native ?: run {
            replySuccess(result, null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                c.reset()
                replySuccess(result, null)
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    private fun handleSealedConfigure(call: BridgeCall, result: BridgeResult) {
        val reader = sealed ?: run { replyError(result, "ConfigurationError", "Sealed assets are not wired for this layer", null); return }
        val allow = call.argument<Boolean>("allowPlainFallback")
        val stringsKey = call.argument<String>("plainStringsKey")
        if (allow == null || (stringsKey != null && !validSealedKey(stringsKey))) {
            replyError(result, "InvalidArgument", "Invalid sealed configuration", null)
            return
        }
        try {
            reader.configure(allow, stringsKey) // synchronous and cheap: the next read sees it (as the Flutter plugin does)
            replySuccess(result, null)
        } catch (e: Exception) {
            replyError(result, "ChannelError", "Native sealed configure failed", null)
        }
    }

    private fun handleSealedLoad(call: BridgeCall, result: BridgeResult) = readSealed(call, result) { reader, key -> reader.bytes(key) }

    private fun handleSealedString(call: BridgeCall, result: BridgeResult) = readSealed(call, result) { reader, key -> reader.string(key) }

    /** One sealed read on [executor] (never the main thread: up to 4 MiB to decrypt and inflate), exactly like [handleSign]. */
    private fun readSealed(call: BridgeCall, result: BridgeResult, read: (SealedReader, String) -> Any?) {
        val reader = sealed ?: run { replyError(result, "ConfigurationError", "Sealed assets are not wired for this layer", null); return }
        val key = call.argument<String>("key")
        if (key == null || !validSealedKey(key)) {
            replyError(result, "InvalidArgument", "Invalid sealed asset key", null)
            return
        }
        executor.execute {
            try {
                replySuccess(result, read(reader, key))
            } catch (e: SealedReadError) {
                replyError(result, e.code, e.message, null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native sealed read failed", null)
            } catch (e: OutOfMemoryError) {
                // Up to 4 MiB compressed plus the plaintext in memory: on a small heap the read fails, the app does not.
                replyError(result, "ChannelError", "Native sealed read out of memory", null)
            }
        }
    }

    /** A sealed asset key: relative, non-empty, no empty, `.` or `..` segment (the same rule the Flutter reader uses).
     * `internal`, not `private`, so each layer's own JVM test can check it directly (hybrid-core has no test of its own). */
    internal fun validSealedKey(key: String): Boolean =
        key.isNotEmpty() && key.length <= 512 && key.split('/').none { it.isEmpty() || it == "." || it == ".." }

    private fun handleCollectSignals(result: BridgeResult) {
        val ctx = context ?: run {
            replyError(result, "NoActivity", "Plugin context is detached", null)
            return
        }
        executor.execute {
            try {
                val snapshot = SignalsCollector().snapshot(ctx)
                val list = snapshot.observations.map { obs ->
                    mapOf(
                        "capabilityId" to obs.capabilityId,
                        "version" to obs.version,
                        "state" to obs.state.name.lowercase(),
                        "source" to obs.source,
                        "observedAt" to obs.observedAt,
                        "data" to obs.detail
                    )
                }
                replySuccess(result, list)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    /**
     * D-05e: the snapshot with `collectedAt` and `durationMs` from the native collector. `rasp` adds the D-05 detectors
     * with [SignalsCollector.RASP_DEADLINE_MS]; with a deadline the collector refuses the main thread, so it runs on the
     * plugin executor like every other call. `collectSignals` above stays the frozen path (six capabilities, no deadline).
     */
    private fun handleCollectSignalsSnapshot(call: BridgeCall, result: BridgeResult) {
        val flags = snapshotFlags(call) ?: run {
            replyError(result, "InvalidRequest:PARAMS", "Invalid request", null) // as on iOS
            return
        }
        val ctx = context ?: run {
            replyError(result, "NoActivity", "Plugin context is detached", null)
            return
        }
        val raw = call.argument<Any>("expectedSignerDigests")
        // Plan 44: optional `deviceThreat` (absent = not collected).
        val deviceThreat = try {
            deviceThreatOptions(call.argument<Any>("deviceThreat"))
        } catch (_: IllegalArgumentException) {
            replyError(result, PluginConfig.ERROR_CODE, "Invalid deviceThreat", null) // the app's configuration
            return
        }
        executor.execute {
            val collector = try {
                signalsCollector(flags, expectedSignerDigests(raw), deviceThreat)
            } catch (_: IllegalArgumentException) {
                // D-12e: a signer list the SDK refuses (not a SHA-256) is the app's configuration, never a signal state.
                replyError(result, PluginConfig.ERROR_CODE, "Invalid expectedSignerDigests", null)
                return@execute
            } catch (_: Exception) {
                replyError(result, "ChannelError", "Native error", null) // review R: anything else is not configuration
                return@execute
            }
            // D-15c: events only while Dart listens; the snapshot itself is the same either way (D-15a).
            feedEvents(collector, feed)
            try {
                replySuccess(result, snapshotReply(collector.snapshot(ctx)))
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    /** D-12e: whether `reattestIfDue` would ask now. Never blocks (a volatile read in the SDK), so it answers here. */
    private fun handleReattestationDue(result: BridgeResult) {
        val n = native ?: run {
            result.error(NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val r = n.reattestation ?: run {
            result.error(NOT_CONFIGURED, NOT_CONFIGURED, null)
            return
        }
        result.success(r.due())
    }

    /**
     * D-12e: [SentomaruReattestation.reattestIfDue] on [reattestExecutor]; the answer is [reattestationReply]. Local
     * failures (`NotEnrolled`, `KeyUnavailable`, `StrongBoxUnavailable`, `Cancelled`) come back as their code.
     * D-06h (0.15.0): with [ignoreLocalWait], the same flow through [SentomaruReattestation.reattest] (the native call that
     * ignores the local wait), for a `challenge` of kind `reattest`: the server decided. Same thread, reply and errors.
     */
    private fun handleReattestIfDue(call: BridgeCall, result: BridgeResult, ignoreLocalWait: Boolean) {
        val n = native ?: run {
            replyError(result, NOT_INITIALIZED, "Sentomaru native client not initialized", null)
            return
        }
        val r = n.reattestation ?: run {
            replyError(result, NOT_CONFIGURED, NOT_CONFIGURED, null)
            return
        }
        val strongBox = call.argument<Boolean>("strongBox") ?: false
        val task = Runnable {
            replyReattestation(result) {
                if (ignoreLocalWait) r.reattest(strongBox) { n.transport.reattest(it) }
                else r.reattestIfDue(strongBox) { n.transport.reattest(it) }
            }
        }
        try {
            reattestExecutor.execute(task)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            replyError(result, "Cancelled", "Cancelled", null) // detached: the executor no longer takes work
        }
    }

    /** Review R of the D-12e: the [result] is always answered, whatever [run] throws (an `Error` included). */
    private fun replyReattestation(result: BridgeResult, run: () -> ReattestationOutcome) {
        val reply = reattestationReplyOrError(run)
        if (reply.error == null) replySuccess(result, reply.value) else replyError(result, reply.error, reply.error, null)
    }

    private fun handleSessionId(result: BridgeResult) {
        val n = native ?: run {
            replySuccess(result, null)
            return
        }
        val c = n.client
        executor.execute {
            try {
                replySuccess(result, c.sessionId())
            } catch (e: SentomaruException) {
                replyError(result, e.error.code, bridgeMessage(e.error), null)
            } catch (e: Exception) {
                replyError(result, "ChannelError", "Native error", null)
            }
        }
    }

    private fun parseChallenge(map: Map<String, Any>): EnrollmentChallenge {
        val id = map["id"] as? String
            ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
        val token = map["token"] as? String
            ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
        val expiresEpoch = (map["expiresAtEpochMs"] as? Number)?.toLong()
            ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
        val attestationB64 = map["attestationChallengeB64"] as? String
            ?: throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))

        val attestation = Base64.getDecoder().decode(attestationB64)
        val expiresAt = Instant.ofEpochMilli(expiresEpoch)
        return EnrollmentChallenge(id, token, attestation, expiresAt)
    }

    private fun replySuccess(result: BridgeResult, value: Any?) {
        mainHandler.post { result.success(value) }
    }

    private fun replyError(result: BridgeResult, code: String, message: String?, details: Any?) {
        mainHandler.post { result.error(code, message, details) }
    }

    /** The four `bool` options of `collectSignalsSnapshot`: `rasp`, `session` (F-08), `screen` (plan 44), `virtualized` (F1-6). */
    internal data class SnapshotFlags(val rasp: Boolean, val session: Boolean, val screen: Boolean, val virtualized: Boolean)

    internal companion object {
        /** Absent or null = false; anything that is not a boolean = null (`InvalidRequest:PARAMS`, as on iOS). */
        fun snapshotFlags(call: BridgeCall): SnapshotFlags? {
            val values = listOf("rasp", "session", "screen", "virtualized").map { key ->
                when (val raw = call.argument<Any>(key)) {
                    null -> false
                    is Boolean -> raw
                    else -> return null
                }
            }
            return SnapshotFlags(values[0], values[1], values[2], values[3])
        }

        fun signalsCollector(flags: SnapshotFlags, expectedSignerDigests: List<String>?, deviceThreat: DeviceThreatOptions?) =
            signalsCollector(flags.rasp, expectedSignerDigests, session = flags.session, deviceThreat = deviceThreat,
                screen = flags.screen, virtualized = flags.virtualized)

        /**
         * The message of a bridge error: the stable code, plus ` server-code=<code>` when Sentomaru's own refusal code is known (issue
         * Sentomaru#401) and, before it, ` attestation-reason=<reason>` when the 422 hardware-not-proven body carried one (underscored
         * token, enroll and rotate only). The code (first argument of the error) and `details` are unchanged; hosts read the suffixes with
         * their own parser (`server-code=` stays last, so the earlier end-anchored parsers keep working).
         */
        fun bridgeMessage(error: SentomaruError, attestationReason: String? = null): String {
            val rejected = error as? EnrollmentError.ServerRejected ?: return error.code
            // `attestation-reason=` goes BEFORE `server-code=`: the host parsers anchor `server-code=<code>` at the end of the message.
            return listOfNotNull(
                error.code,
                attestationReason?.let { "attestation-reason=$it" },
                rejected.serverCode?.let { "server-code=$it" },
            ).joinToString(" ")
        }

        private const val NOT_INITIALIZED = "NotInitialized"

        /** D-15c: what the EventChannel sends to Dart for a signal event (closed fields only, as the SDK built them). */
        fun signalEventReply(event: SentomaruSignalEvent): Map<String, Any> = mapOf(
            "kind" to "signal",
            "type" to event.type,
            "capabilityId" to event.capabilityId,
            "capabilityVersion" to event.capabilityVersion,
            "state" to event.state.name,
            "reasonCodes" to event.reasonCodes.toList(),
            "catalogVersion" to event.catalogVersion,
            "sequence" to event.sequence,
        )

        /** D-15c: what the EventChannel sends to Dart for a server response event. */
        fun serverResponseReply(event: SentomaruServerResponseEvent): Map<String, Any?> = mapOf(
            "kind" to "server_response",
            "code" to event.code,
            "challengeKind" to event.challengeKind,
            "httpStatus" to event.httpStatus,
            "sequence" to event.sequence,
        )

        /** D-12e: reattestation asked without its routes in the configuration (as `renewSession` without `renewalUrl`). */
        const val NOT_CONFIGURED = "InvalidRequest:PARAMS"

        /**
         * D-05e: without [rasp] the frozen collector of `collectSignals` (six detectors, no deadline); with it
         * `defaultDetectors() + raspDetectors()` and [SignalsCollector.RASP_DEADLINE_MS]. The plugin does not depend on
         * `signals-rasp`: the host app adds it to run the `root_artifacts` package check.
         *
         * D-12e: [expectedSignerDigests] non-null adds `appIntegrityDetectors(expectedSignerDigests)` last. With [rasp]
         * the deadline gets [SignalsCollector.APP_INTEGRITY_BUDGET_MS] more over [SignalsCollector.RASP_DEADLINE_MS];
         * without it there is still no deadline (review R: the six keep their 0.12.0 behaviour). Null keeps both paths
         * above exactly as they were. [env] and
         * [codeDigests] are the SDK defaults; tests pass doubles.
         *
         * F-08 parity: [session] adds `sessionDetectors()` (`location_mock`, `call_active`) after the others; with [rasp]
         * the deadline gets [SignalsCollector.SESSION_BUDGET_MS] more, without it there is still no deadline.
         *
         * Plan 44 (Flutter parity): [deviceThreat] non-null adds `deviceThreatDetectors(...)` (`a11y_risk`, `overlay`,
         * `ime_untrusted`, `synthetic_input`, `known_malware`) with the app's own lists, and [screen] adds
         * `screenDetectors()` (`screen_capture`, `screen_shared`), both after the others; with [rasp] the deadline gets
         * [SignalsCollector.DEVICE_THREAT_BUDGET_MS] and [SignalsCollector.SCREEN_BUDGET_MS] more, without it there is still
         * no deadline. `overlay` and `screen_capture` count only what the marked screens fed (see the Flutter plugin's
         * screen marks and `ScreenShield`).
         */
        /** D-15c: gives [collector] the bridge's events only while Dart listens (review R I-3: testable on the JVM). */
        fun feedEvents(collector: SignalsCollector, feed: SignalEventFeed) {
            feed.current()?.let { collector.events = it }
        }

        fun signalsCollector(
            rasp: Boolean,
            expectedSignerDigests: List<String>? = null,
            env: PlatformEnvironment = AndroidPlatformEnvironment,
            codeDigests: CodeDigestCache = CodeDigestCache.shared,
            session: Boolean = false,
            deviceThreat: DeviceThreatOptions? = null,
            screen: Boolean = false,
            virtualized: Boolean = false,
        ): SignalsCollector {
            if (!rasp && expectedSignerDigests == null && !session && deviceThreat == null && !screen && !virtualized &&
                env === AndroidPlatformEnvironment
            ) return SignalsCollector()
            val detectors = SignalsCollector.defaultDetectors(env = env) +
                (if (rasp) SignalsCollector.raspDetectors(env = env) else emptyList()) +
                (expectedSignerDigests?.let { SignalsCollector.appIntegrityDetectors(it, env = env, codeDigests = codeDigests) }
                    ?: emptyList()) +
                (if (session) SignalsCollector.sessionDetectors(env = env) else emptyList()) +
                (deviceThreat?.let {
                    SignalsCollector.deviceThreatDetectors(it.riskyAccessibilityPackages, it.knownInputMethodPackages, env = env)
                } ?: emptyList()) +
                (if (screen) SignalsCollector.screenDetectors(env = env) else emptyList()) +
                (if (virtualized) SignalsCollector.virtualDetectors() else emptyList())
            // Review R of the D-12e: no deadline without rasp, so opting in to the app integrity signals never turns the
            // six frozen ones into UNKNOWN timeout; the three bound themselves (code_integrity waits at most 15 ms).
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

        /**
         * Plan 44: the channel's `deviceThreat`: absent = null (not collected); a map whose two optional keys
         * (`riskyAccessibilityPackages`, `knownInputMethodPackages`) are lists of strings, else refused.
         */
        fun deviceThreatOptions(raw: Any?): DeviceThreatOptions? {
            if (raw == null) return null
            val map = raw as? Map<*, *> ?: throw IllegalArgumentException("deviceThreat is not a map")
            fun list(key: String): List<String> = when (val v = map[key]) {
                null -> emptyList()
                is List<*> -> v.map { it as? String ?: throw IllegalArgumentException("$key holds a value that is not text") }
                else -> throw IllegalArgumentException("$key is not a list")
            }
            return DeviceThreatOptions(list("riskyAccessibilityPackages"), list("knownInputMethodPackages"))
        }

        /** D-12e: the channel's `expectedSignerDigests`: absent = null (not collected); a list of strings, else refused. */
        fun expectedSignerDigests(raw: Any?): List<String>? = when (raw) {
            null -> null
            is List<*> -> raw.map { it as? String ?: throw IllegalArgumentException("expected signer digest is not text") }
            else -> throw IllegalArgumentException("expectedSignerDigests is not a list")
        }

        /**
         * Review R of the D-12e: runs a reattestation and never lets it escape: a [SentomaruException] is its code, an
         * interrupt is `Cancelled`, any other [Throwable] (an `Error` included) is `ChannelError`.
         */
        fun reattestationReplyOrError(run: () -> ReattestationOutcome): ReattestationReply = try {
            ReattestationReply(reattestationReply(run()), null)
        } catch (e: SentomaruException) {
            ReattestationReply(null, e.error.code)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            ReattestationReply(null, "Cancelled")
        } catch (e: Throwable) {
            ReattestationReply(null, "ChannelError")
        }

        /**
         * D-12e: what `reattestIfDue` sends to Dart. `outcome` is `completed` (with the server's `result`), `notNow`
         * (`reason` = [ReattestationWait] name, `retryAfterMs`) or `refused` (`code`, `status`; status 0 = refused
         * locally, e.g. an expired challenge).
         */
        fun reattestationReply(outcome: ReattestationOutcome): Map<String, Any?> = when (outcome) {
            is ReattestationCompleted -> mapOf("outcome" to "completed", "result" to outcome.result.let { r ->
                mapOf(
                    "installationId" to r.installationId,
                    "challengeId" to r.challengeId,
                    "reattestedAt" to r.reattestedAt.toString(),
                    "hardwareStatus" to r.hardwareStatus,
                    "attestationStatus" to r.attestationStatus,
                    "attestationReason" to r.attestationReason,
                    "buildMatchState" to r.buildMatchState,
                    "buildMatchReason" to r.buildMatchReason,
                    "appIdentityState" to r.appIdentityState,
                    "appIdentityReason" to r.appIdentityReason,
                    "replayed" to r.replayed,
                )
            })
            is ReattestationNotNow -> mapOf("outcome" to "notNow", "reason" to outcome.reason.name,
                "retryAfterMs" to outcome.retryAfter.toMillis())
            is ReattestationRefused -> mapOf("outcome" to "refused", "code" to outcome.code, "status" to outcome.status)
        }

        /** What `collectSignalsSnapshot` sends to Dart; each observation as in `collectSignals` (`data` = detail). */
        fun snapshotReply(snapshot: SignalsSnapshot): Map<String, Any> = mapOf(
            "collectedAt" to snapshot.collectedAt,
            "durationMs" to snapshot.durationMs,
            "observations" to snapshot.observations.map { obs ->
                mapOf(
                    "capabilityId" to obs.capabilityId,
                    "version" to obs.version,
                    "state" to obs.state.name.lowercase(),
                    "source" to obs.source,
                    "observedAt" to obs.observedAt,
                    "data" to obs.detail
                )
            },
        )

        /** D-04b: what `reenrollmentReason` sends to Dart: the [ReenrollmentReason] name (`APP_UPDATED`) or null. */
        fun reenrollmentReply(client: SentomaruClient): String? = client.reenrollmentReason()?.name

        /**
         * Why `renewSession` is not attempted now, or null to renew: inside the backoff of the last failed renewal ->
         * [EnrollmentError.RenewalBackoff] (Dart `renewalBackoff`; wait and retry); otherwise unable to renew at all (no
         * renewal URL, not enrolled) -> `InvalidRequest:PARAMS`.
         */
        fun renewalRefusal(backingOff: Boolean, canRenewNow: Boolean): SentomaruError? = when {
            backingOff -> EnrollmentError.RenewalBackoff()
            !canRenewNow -> SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS)
            else -> null
        }

        /**
         * PlatformException details of a `renewSession` refusal: for [EnrollmentError.RenewalBackoff] the
         * [SentomaruError.code] of the failure that started the backoff (`ServerRejected:SUSPENDED`, the same string the
         * serverRejected path sends as code), else null.
         */
        fun refusalDetails(refusal: SentomaruError, lastFailure: String?): String? =
            if (refusal is EnrollmentError.RenewalBackoff) lastFailure else null

        /**
         * J-04r + LIFE-02: marks the grant stale and renews it, for the answer about [expectedSessionId] (null: the caller
         * did not say, as before). Both steps check the session under the client lock; a grant that changed meanwhile
         * ends in `Cancelled` and nothing is written.
         */
        fun renewForSession(c: SentomaruClient, expectedSessionId: String?,
            send: (br.com.ebees.sentomaru.core.SignedMessage) -> br.com.ebees.sentomaru.sdk.RenewedGrant): br.com.ebees.sentomaru.sdk.EnrollmentGrant {
            c.markGrantStale(expectedSessionId)
            return c.renew(expectedSessionId, send)
        }

        /** The PlatformException `handleRenewSession` replies for [gate] (code = message), or null to renew. */
        fun renewalRefusalReply(gate: SentomaruClient.RenewalGate): RefusalReply? =
            renewalRefusal(gate.backingOff, gate.canRenewNow)?.let {
                RefusalReply(it.code, refusalDetails(it, gate.lastFailure))
            }
    }

    /** What a reattestation answers: the [value] map, or the PlatformException [error] code (also the message). */
    class ReattestationReply(val value: Map<String, Any?>?, val error: String?)

    /** A `renewSession` refusal as sent to Dart: PlatformException code (also the message) and details. */
    class RefusalReply(val code: String, val details: String?)
}
