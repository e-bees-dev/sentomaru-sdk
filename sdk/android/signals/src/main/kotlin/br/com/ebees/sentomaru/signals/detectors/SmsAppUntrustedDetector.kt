package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import br.com.ebees.sentomaru.signals.*
import java.time.Clock

/**
 * #914 (consultive, declared): the default SMS app, the role a banking trojan asks for to read and hide the codes sent
 * by SMS (plan 44, technique T5), reduced to fixed codes; never the package name.
 *
 * - `result=no_telephony` (UNSUPPORTED): the device has no SMS messaging (neither `FEATURE_TELEPHONY_MESSAGING` nor
 *   `FEATURE_TELEPHONY`).
 * - `result=no_default` (UNKNOWN): no default SMS app visible to this app. `Telephony.Sms.getDefaultSmsPackage` answers
 *   null also when the holder is not visible to the app (Android 11+), when the app runs in a profile without the SMS
 *   role (work, restricted or clone profile) and when the holder lost a component the role requires: null is "nothing
 *   read", never "no risk" (review A1 of #914).
 * - `result=listed` (DETECTED, `listVersion`): the default SMS app is on the signed list of known malware AND one of its
 *   signing certificates matches the list (the same check as `known_malware`; package name alone never matches).
 * - `result=system` (NOT_DETECTED, the only one): a system app (`FLAG_SYSTEM` or `FLAG_UPDATED_SYSTEM_APP`) that is not listed.
 * - `result=third_party` (UNKNOWN, `installer` = `play`, `none`, `other` or `unknown`; `reference=none` without a valid
 *   list): many people choose another SMS app, so an unknown one is never DETECTED. The installer is context only.
 * - `partial=package` (UNKNOWN): the name was read but the package is not visible to the app; `partial=certificates`
 *   (UNKNOWN): the package is on the list and its certificates could not be read, or the read gave none.
 * - ERROR: the telephony feature or the default SMS app could not be read.
 *
 * No state is kept on the device: a change of the default SMS app is seen by the server across evaluations.
 */
class SmsAppUntrustedDetector(
    private val store: MalwareListStore = MalwareListStore.shared,
    private val clock: Clock = Clock.systemUTC(),
    private val env: PlatformEnvironment = AndroidPlatformEnvironment,
) : SignalDetector {
    override val capabilityId = "sms_app_untrusted"
    override val version = "1.0.0"
    override val budgetMs = 3L

    override fun detect(context: Context): SignalObservation {
        val now = clock.instant()
        val observedAt = now.toString()
        fun observation(state: SignalState, detail: Map<String, String> = emptyMap()) =
            SignalObservation(capabilityId, version, state, "client_observed", observedAt, LinkedHashMap(detail))
        return try {
            if (!env.hasTelephonyMessaging(context)) return observation(SignalState.UNSUPPORTED, mapOf("result" to "no_telephony"))
            val sms = env.defaultSmsPackage(context) ?: return observation(SignalState.UNKNOWN, mapOf("result" to "no_default"))
            val facts = try {
                env.packageFacts(context, sms)
            } catch (e: Exception) {
                if (e is InterruptedException) Thread.currentThread().interrupt()
                null
            } catch (_: LinkageError) {
                null
            } ?: return observation(SignalState.UNKNOWN, mapOf("partial" to "package"))
            val list = try {
                store.current()?.takeIf { it.hasLiveEntries(now) }
            } catch (e: Exception) {
                if (e is InterruptedException) Thread.currentThread().interrupt()
                null
            }
            if (list != null && sms in list.packagesAt(now)) {
                val certs = try {
                    env.signingCertSha256(context, sms)
                } catch (e: Exception) {
                    if (e is InterruptedException) Thread.currentThread().interrupt()
                    null
                } catch (_: LinkageError) {
                    null
                }?.takeIf { it.isNotEmpty() } ?: return observation(SignalState.UNKNOWN, mapOf("partial" to "certificates"))
                if (certs.any { list.matches(sms, it, now) }) {
                    return observation(SignalState.DETECTED, mapOf("result" to "listed", "listVersion" to list.version))
                }
            }
            if (facts.system) return observation(SignalState.NOT_DETECTED, mapOf("result" to "system"))
            val installer = if (facts.installerKnown) InstallerClassDetector.classOf(facts.installer) else "unknown"
            val detail = linkedMapOf("result" to "third_party", "installer" to installer)
            if (list == null) detail["reference"] = "none"
            observation(SignalState.UNKNOWN, detail)
        } catch (e: Exception) {
            if (e is InterruptedException) Thread.currentThread().interrupt()
            observation(SignalState.ERROR)
        } catch (_: LinkageError) {
            observation(SignalState.ERROR) // an old platform or a stripped binary: never a crash in the collection
        }
    }
}
