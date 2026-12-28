package br.com.ebees.sentomaru.perf

import android.os.Build
import android.os.Bundle
import android.os.Debug
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import br.com.ebees.sentomaru.signals.AndroidPlatformEnvironment
import br.com.ebees.sentomaru.signals.MalwareList
import br.com.ebees.sentomaru.signals.MalwareListStore
import br.com.ebees.sentomaru.signals.SignalsCollector
import br.com.ebees.sentomaru.signals.detectors.KnownMalwareDetector
import br.com.ebees.sentomaru.signals.detectors.SmsAppUntrustedDetector
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import org.junit.Test
import org.junit.runner.RunWith

/**
 * D-05d-2: the emulator layer of the RASP matrix (the vendor's matrix check), driven by
 * the vendor's run d05d emulator check on an AVD (never on the reference device, never in the PR CI).
 * Arguments:
 * - `d05d` = `collect`, `debugger`, `frida`, `g13hook`, `osversion`, `smsapp` or `malware`; absent, the test returns at once (guard clause, as `RaspCostInstrumentedTest`),
 *   so a plain `connectedDebugAndroidTest` stays green without measuring anything;
 * - collect: `rounds` (default 20) rounds of the six D-05 detectors (`raspDetectors()`), each one guarded like the
 *   collector (`RaspCost.detectOnce`: a throw is ERROR `thrown=1`, never clean). The deadline is the collector's
 *   concern (D-05c); here each detector gives its own verdict;
 * - debugger: a daemon thread of this process calls `Debug.waitForDebugger()` (a debuggable app may; the VM then
 *   reports `waitingForDebugger`), and once the flag is up `rounds` rounds are taken (phase `waiting`). Then the
 *   status `d05dDebugger=waiting` asks the runner to attach `jdb` over JDWP, the test waits up to `attachS` (default
 *   60) seconds for `Debug.isDebuggerConnected()`, waits for the waiting flag to drop (`waitForDebugger()` returns a
 *   moment after the attach) and takes `rounds` more rounds (phase `connected`) while it stays attached. `am set-debug-app -w` is not used: with it the VM waits in `bindApplication`, before any app code runs,
 *   so the app itself can never observe the waiting state;
 * - frida (D-05d-3): `rounds` rounds as the app is (phase `before`), then the status `d05dFrida=ready` asks the runner to
 *   attach a Frida agent to this process; the agent rewrites what the detectors return and creates the marker file
 *   `d05d-frida-hooked` in this app's files directory when its hooks are in place. The test waits up to `fridaS`
 *   (default 60) seconds for the marker and takes `rounds` more rounds (phase `hooked`). Without the marker there is no
 *   `hooked` phase and the runner counts the scenario as not ok;
 * - g13hook (G13, catalog 1.23.0; driven by `verification/run_g13_hook_emulator.py` in the `rasp-emulator` job with the pinned
 *   Frida 17.27.6; not run on main yet): the same handshake as `frida`, with `nativeHookDetectors()` instead of the six D-05 detectors and
 *   the marker `g13-native-hook-attached`. The runner attaches `verification/rasp/frida/g13-native-hook.js`, which only
 *   places inline hooks on libc (it rewrites nothing), so the phase `attached` is expected to read `native_hook_indicated`
 *   DETECTED (`frida_thread`, `frida_map` or `libc_prologue`) and the phase `before` NOT_DETECTED.
 *   Nothing is measured until the job has run; "not detected" is a result the report records as such;
 * - osversion (#827, w221-8; driven by `verification/rasp/run_os_version_emulator.py` in the `rasp-emulator` job): `rounds` rounds
 *   of the shipped `os_version` detector (the one `SignalsCollector.defaultDetectors()` lists), phase `collect` as the other modes,
 *   plus `osVersion`: the distinct `detail` maps it sent (`sdk_int`, `release`, `security_patch`; build values, no identifier) and
 *   the raw `Build.VERSION` values, for the runner to check against `getprop`. The server side (rule `osVersion.knownExploited`)
 *   is evaluated by the runner from that detail, never here;
 * - smsapp (#914, catalog 1.27.0; driven by `verification/rasp/run_sms_app_emulator.py` in the `rasp-emulator` job): `rounds` rounds of
 *   the shipped `sms_app_untrusted` detector with `AndroidPlatformEnvironment`, phase `collect`, plus `smsApp.details`: the distinct
 *   `detail` maps it sent (fixed codes only, never a package). The runner switches the real default SMS app (`cmd role
 *   add-role-holder android.app.role.SMS`) between runs. `smsList` picks the lab list loaded into a fresh `MalwareListStore`:
 *   `none` (no list), `match` (the lab SMS app's package with its signing certificate as this device reads it) or `othercert` (the
 *   same package with a certificate it does not have). The list is signed here with a key made for the run; it never leaves the AVD;
 * - malware (#721, critério 2, ensaio em emulador; driven by `verification/rasp/run_known_malware_emulator.py`): `rounds` rounds of
 *   the shipped `known_malware` detector with `AndroidPlatformEnvironment`, against a lab list loaded into a fresh
 *   `MalwareListStore`. The inert artifact is this app itself: `malwareList` = `none` (no list), `match` (this app's package with
 *   its signing certificate as this device reads it), `othercert` (the same package with a certificate it does not have) or
 *   `expiring` (the `match` entry valid for `expireS` seconds, 20 by default: phase `fresh`, then, once the entry is past its
 *   `expiresAt`, phase `expired`). The list is signed here with a key made for the run, like the `smsapp` one: it never leaves
 *   the AVD and is not in any published artifact (this test APK is never published). `knownMalware.details` carries the distinct
 *   (state, detail) per phase, fixed codes only (`listVersion` `lab-721.1`);
 * - in every mode the JSON (states and details per capability, fixed codes only) goes to the instrumentation result
 *   `d05d`, with `debuggable` (the `FLAG_DEBUGGABLE` of this build) for the runner to check the build it installed.
 * Off the main thread (the instrumentation thread; checked).
 */
@RunWith(AndroidJUnit4::class)
class RaspMatrixInstrumentedTest {

    @Test
    fun rasp_matrix() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val arguments = InstrumentationRegistry.getArguments()
        val mode = arguments.getString("d05d") ?: return
        RaspCost.requireWorkerThread()
        val context = instrumentation.targetContext
        val rounds = arguments.getString("rounds")?.toInt() ?: 20
        require(rounds in 1..500) { "rounds must be 1..500" }
        val detectors = when (mode) {
            "g13hook" -> SignalsCollector.nativeHookDetectors()
            "osversion" -> SignalsCollector.defaultDetectors().filter { it.capabilityId == "os_version" }
            "smsapp" -> listOf(SmsAppUntrustedDetector(labSmsList(context, arguments.getString("smsList") ?: "none"), Clock.systemUTC(), AndroidPlatformEnvironment))
            "malware" -> listOf(KnownMalwareDetector(labMalwareList(context, arguments.getString("malwareList") ?: "none",
                arguments.getString("expireS")?.toLong() ?: 20), Clock.systemUTC(), AndroidPlatformEnvironment))
            else -> SignalsCollector.raspDetectors()
        }
        val take = {
            val tally = Tally()
            repeat(rounds) { detectors.forEach { tally.countOnly(RaspCost.detectOnce(it, context)) } }
            tally.toJson(samples = false)
        }
        val debuggable = context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
        val result = JSONObject().put("mode", mode).put("rounds", rounds).put("debuggable", debuggable)
            .put("selinuxDomain", RaspCost.selinuxDomain())
        val phases = JSONObject()
        try {
            when (mode) {
                "collect" -> phases.put("collect", take())
                "debugger" -> {
                    val attachS = arguments.getString("attachS")?.toLong() ?: 60
                    Thread({ Debug.waitForDebugger() }, "d05d-wait-for-debugger").apply { isDaemon = true }.start()
                    check(poll(10_000) { Debug.waitingForDebugger() }) { "waitingForDebugger never came up" }
                    phases.put("waiting", take())
                    instrumentation.sendStatus(STATUS_CODE, Bundle().apply { putString("d05dDebugger", "waiting") })
                    val connected = poll(attachS * 1_000) { Debug.isDebuggerConnected() }
                    result.put("debuggerConnected", connected)
                    // waitForDebugger() returns a moment after the attach: the connected phase starts once the waiting
                    // flag is down, so its rounds see the attached debugger alone
                    if (connected) {
                        result.put("waitEnded", poll(10_000) { !Debug.waitingForDebugger() })
                        phases.put("connected", take())
                    }
                }
                "frida", "g13hook" -> {
                    val fridaS = arguments.getString("fridaS")?.toLong() ?: 60
                    val g13 = mode == "g13hook"
                    val marker = File(context.filesDir, if (g13) G13_MARKER else FRIDA_MARKER).apply { delete() }
                    phases.put("before", take())
                    instrumentation.sendStatus(STATUS_CODE, Bundle().apply { putString("d05dFrida", "ready") })
                    val hooked = poll(fridaS * 1_000) { marker.exists() }
                    result.put("hooked", hooked)
                    if (hooked) phases.put(if (g13) "attached" else "hooked", take())
                    marker.delete()
                }
                "osversion" -> {
                    phases.put("collect", take())
                    val details = JSONArray()
                    repeat(rounds) {
                        RaspCost.detectOnce(detectors.single(), context).forEach { observation ->
                            val detail = JSONObject(observation.detail.toSortedMap() as Map<*, *>).put("state", observation.state.name)
                            if ((0 until details.length()).none { details.getJSONObject(it).toString() == detail.toString() }) details.put(detail)
                        }
                    }
                    result.put("osVersion", JSONObject().put("details", details)
                        .put("build", JSONObject().put("sdkInt", Build.VERSION.SDK_INT).put("release", Build.VERSION.RELEASE)
                            .put("securityPatch", Build.VERSION.SECURITY_PATCH)))
                }
                "smsapp" -> {
                    phases.put("collect", take())
                    val details = JSONArray()
                    repeat(rounds) {
                        RaspCost.detectOnce(detectors.single(), context).forEach { observation ->
                            val detail = JSONObject(observation.detail.toSortedMap() as Map<*, *>).put("state", observation.state.name)
                            if ((0 until details.length()).none { details.getJSONObject(it).toString() == detail.toString() }) details.put(detail)
                        }
                    }
                    result.put("smsApp", JSONObject().put("details", details).put("smsList", arguments.getString("smsList") ?: "none"))
                }
                "malware" -> {
                    val which = arguments.getString("malwareList") ?: "none"
                    val details = JSONObject()
                    val phase = { name: String ->
                        phases.put(name, take())
                        details.put(name, distinctDetails(detectors.single(), context, rounds))
                    }
                    phase(if (which == "expiring") "fresh" else "collect")
                    if (which == "expiring") {
                        val until = checkNotNull(labMalwareExpiresAt) { "the expiring list has no entry" }
                        while (Instant.now() <= until) Thread.sleep(200)
                        phase("expired")
                    }
                    result.put("knownMalware", JSONObject().put("details", details).put("malwareList", which))
                }
                else -> throw IllegalArgumentException("d05d must be collect, debugger, frida, g13hook, osversion, smsapp or malware")
            }
        } finally {
            instrumentation.addResults(Bundle().apply { putString("d05d", result.put("phases", phases).toString()) })
        }
    }

    /** The distinct (state, detail) of `rounds` rounds of one detector, in the order they first came. */
    private fun distinctDetails(detector: br.com.ebees.sentomaru.signals.SignalDetector, context: android.content.Context, rounds: Int): JSONArray {
        val details = JSONArray()
        repeat(rounds) {
            RaspCost.detectOnce(detector, context).forEach { observation ->
                val detail = JSONObject(observation.detail.toSortedMap() as Map<*, *>).put("state", observation.state.name)
                if ((0 until details.length()).none { details.getJSONObject(it).toString() == detail.toString() }) details.put(detail)
            }
        }
        return details
    }

    private var labMalwareExpiresAt: Instant? = null

    /** #721: the lab list for `malware`, signed with a key made for this run (never a real list, never leaves the AVD). The listed
     *  package is this app's own: an inert artifact, installed and visible to the SDK without anything else on the AVD. */
    private fun labMalwareList(context: android.content.Context, which: String, expireS: Long): MalwareListStore {
        val store = MalwareListStore()
        if (which == "none") return store
        require(which in setOf("match", "othercert", "expiring")) { "malwareList must be none, match, othercert or expiring" }
        require(expireS in 5..600) { "expireS must be 5..600" }
        val own = context.packageName
        val cert = if (which == "othercert") "0".repeat(64) else AndroidPlatformEnvironment.signingCertSha256(context, own).first()
        val expiresAt = contractInstant(if (which == "expiring") expireS else 86_400)
        labMalwareExpiresAt = Instant.parse(expiresAt)
        store.update(signedLabList("lab-721.1", listOf(Triple(own, cert, expiresAt))), labKeys.public.encoded)
        return store
    }

    private val labKeys by lazy { KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair() }

    /** Now plus `seconds`, in the contract's form: whole seconds and `Z` (`MalwareList` refuses a fraction as `shape`, and
     *  `Instant.now()` on Android carries milliseconds). */
    private fun contractInstant(seconds: Long): String = Instant.now().plusSeconds(seconds).truncatedTo(ChronoUnit.SECONDS).toString()

    private fun signedLabList(version: String, entries: List<Triple<String, String, String>>): String {
        val generatedAt = contractInstant(-60)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(labKeys.private)
            update(MalwareList.signedText(version, generatedAt, entries))
            Base64.getEncoder().encodeToString(sign())
        }
        val rows = entries.joinToString(",") { """{"package":"${it.first}","certSha256":"${it.second}","expiresAt":"${it.third}"}""" }
        return """{"format":"sentomaru-malware-list-v1","version":"$version","generatedAt":"$generatedAt","entries":[$rows],"signature":"$signature"}"""
    }

    /** #914: the lab list for `smsapp`, signed with a key made for this run (never a real list, never leaves the AVD). */
    private fun labSmsList(context: android.content.Context, which: String): MalwareListStore {
        val store = MalwareListStore()
        if (which == "none") return store
        require(which == "match" || which == "othercert") { "smsList must be none, match or othercert" }
        val cert = if (which == "match") AndroidPlatformEnvironment.signingCertSha256(context, LAB_SMS_PACKAGE).first() else "0".repeat(64)
        store.update(signedLabList("lab-914.1", listOf(Triple(LAB_SMS_PACKAGE, cert, contractInstant(86_400)))), labKeys.public.encoded)
        return store
    }

    private fun poll(timeoutMs: Long, condition: () -> Boolean): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (System.nanoTime() < deadline) {
            if (condition()) return true
            Thread.sleep(100)
        }
        return condition()
    }

    private companion object {
        const val FRIDA_MARKER = "d05d-frida-hooked"
        const val G13_MARKER = "g13-native-hook-attached"
        const val LAB_SMS_PACKAGE = "br.com.ebees.sentomaru.lab.tecnicas.sms" // sdk/android/tecnicas-sms
        const val STATUS_CODE = 3 // not one of AndroidJUnitRunner's status codes (1, 0, -1, -2, -3, -4)
    }
}
