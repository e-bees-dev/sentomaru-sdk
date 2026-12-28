package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.SmsAppUntrustedDetector
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/**
 * #914: `sms_app_untrusted` by doubles. Every row of the approved table of states, the borders, and that no package
 * name, installer name or certificate leaves the detector. `listed` needs the package AND a matching certificate.
 */
class SmsAppUntrustedTest {
    private val now = Instant.parse("2026-12-23T10:00:00Z")
    private val clock = Clock.fixed(now, ZoneOffset.UTC)
    private val context: Context = object : android.content.ContextWrapper(null) {}
    private val keys: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val evilCert = "e".repeat(64)
    private val otherCert = "f".repeat(64)
    private val evil = "com.evil.smsgrabber"

    private fun listJson(entries: List<Triple<String, String, String>> = listOf(Triple(evil, evilCert, "2027-06-01T00:00:00Z"))): String {
        val version = "2026-12-23.1"
        val generatedAt = "2026-12-23T09:00:00Z"
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(MalwareList.signedText(version, generatedAt, entries))
            Base64.getEncoder().encodeToString(sign())
        }
        val rows = entries.joinToString(",") { """{"package":"${it.first}","certSha256":"${it.second}","expiresAt":"${it.third}"}""" }
        return """{"format":"sentomaru-malware-list-v1","version":"$version","generatedAt":"$generatedAt","entries":[$rows],"signature":"$sig"}"""
    }

    class SmsEnv(
        var telephony: Boolean = true,
        var sms: String? = "com.google.android.apps.messaging",
        var facts: Map<String, PackageFacts> = mapOf("com.google.android.apps.messaging" to PackageFacts(true, null, installerKnown = true)),
        var certs: Map<String, Set<String>> = emptyMap(),
        var telephonyFailure: Throwable? = null,
        var smsFailure: Throwable? = null,
        var factsFailure: Throwable? = null,
        var certFailure: Throwable? = null,
    ) : DetectorsTest.FakeEnv() {
        var smsReads = 0
        var certReads = 0
        override fun hasTelephonyMessaging(context: Context): Boolean { telephonyFailure?.let { throw it }; return telephony }
        override fun defaultSmsPackage(context: Context): String? { smsReads++; smsFailure?.let { throw it }; return sms }
        override fun packageFacts(context: Context, packageName: String): PackageFacts? { factsFailure?.let { throw it }; return facts[packageName] }
        override fun signingCertSha256(context: Context, packageName: String): Set<String> {
            certReads++
            certFailure?.let { throw it }
            return certs[packageName] ?: emptySet()
        }
    }

    private val failures: List<Throwable> = listOf(
        SecurityException("denied"), IOException("read failed"), IllegalStateException("manager unavailable"),
        UnsupportedOperationException("not provided"), NoClassDefFoundError("missing"), AbstractMethodError("old binary"),
    )

    private fun detect(env: PlatformEnvironment, list: String? = listJson()): SignalObservation {
        val store = MalwareListStore()
        if (list != null) store.update(list, keys.public.encoded)
        return SmsAppUntrustedDetector(store, clock, env).detect(context)
    }

    private fun thirdParty(installer: String?, known: Boolean = true) =
        SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, installer, known)), certs = mapOf(evil to setOf(otherCert)))

    @Test
    fun noTelephonyIsUnsupportedAndReadsNothingElse() {
        val env = SmsEnv(telephony = false)
        val obs = detect(env)
        assertEquals(SignalState.UNSUPPORTED, obs.state)
        assertEquals(mapOf("result" to "no_telephony"), obs.detail)
        assertEquals(0, env.smsReads)
    }

    @Test
    fun noDefaultSmsAppVisibleIsUnknownNeverNotDetected() {
        // Review A1: null is also an invisible holder, a work profile or a holder without the role's components.
        val obs = detect(SmsEnv(sms = null))
        assertEquals(SignalState.UNKNOWN, obs.state)
        assertEquals(mapOf("result" to "no_default"), obs.detail)
    }

    @Test
    fun onlySystemIsNotDetected() {
        val notDetected = listOf(SmsEnv(), SmsEnv(sms = null), thirdParty(null), SmsEnv(sms = "com.gone", facts = emptyMap()))
            .map { detect(it) }.filter { it.state == SignalState.NOT_DETECTED }.map { it.detail }
        assertEquals(listOf(mapOf("result" to "system")), notDetected)
    }

    @Test
    fun aListedPackageWhoseReadGivesNoCertificateIsPartialNeverThirdParty() {
        // Review B3: an empty set is a failed read, not "another certificate".
        val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certs = emptyMap())
        val obs = detect(env)
        assertEquals(SignalState.UNKNOWN, obs.state)
        assertEquals(mapOf("partial" to "certificates"), obs.detail)
    }

    @Test
    fun smsNeedsBothFlagsAbsentToBeUnsupported() {
        // Review M3: Android 13+ with a vendor partition that predates FEATURE_TELEPHONY_MESSAGING still has SMS.
        val telephonyOnly = { f: String -> f == "android.hardware.telephony" }
        assertTrue(AndroidPlatformEnvironment.smsCapable(33, telephonyOnly))
        assertTrue(AndroidPlatformEnvironment.smsCapable(34) { it == "android.hardware.telephony.messaging" })
        assertTrue(AndroidPlatformEnvironment.smsCapable(28, telephonyOnly))
        assertFalse(AndroidPlatformEnvironment.smsCapable(34) { false })
        assertFalse("the API 33 flag is not read below API 33", AndroidPlatformEnvironment.smsCapable(32) { it == "android.hardware.telephony.messaging" })
    }

    @Test
    fun aSystemAppIsNotDetected() {
        val obs = detect(SmsEnv())
        assertEquals(SignalState.NOT_DETECTED, obs.state)
        assertEquals(mapOf("result" to "system"), obs.detail)
    }

    @Test
    fun aListedAppWithItsCertificateIsDetectedWithTheListVersion() {
        val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, "com.android.vending", true)), certs = mapOf(evil to setOf(evilCert)))
        val obs = detect(env)
        assertEquals(SignalState.DETECTED, obs.state)
        assertEquals(mapOf("result" to "listed", "listVersion" to "2026-12-23.1"), obs.detail)
    }

    @Test
    fun aListedSystemAppWithItsCertificateIsStillDetected() {
        val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(true, null, true)), certs = mapOf(evil to setOf(otherCert, evilCert)))
        assertEquals(SignalState.DETECTED, detect(env).state)
    }

    @Test
    fun theListedPackageWithAnotherCertificateIsNeverListed() {
        val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certs = mapOf(evil to setOf(otherCert)))
        val obs = detect(env)
        assertEquals(SignalState.UNKNOWN, obs.state)
        assertEquals(mapOf("result" to "third_party", "installer" to "none"), obs.detail)
        val noCert = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certs = emptyMap())
        assertEquals("no certificate read is not a match", mapOf("partial" to "certificates"), detect(noCert).detail)
    }

    @Test
    fun anExpiredEntryDoesNotMatch() {
        val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certs = mapOf(evil to setOf(evilCert)))
        val obs = detect(env, listJson(listOf(Triple(evil, evilCert, "2026-12-01T00:00:00Z"), Triple("com.other", otherCert, "2027-06-01T00:00:00Z"))))
        assertEquals(SignalState.UNKNOWN, obs.state)
        assertEquals("third_party", obs.detail["result"])
    }

    @Test
    fun aListedPackageWhoseCertificatesCannotBeReadIsPartial() {
        for (error in failures) {
            val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certFailure = error)
            val obs = detect(env)
            assertEquals(error.toString(), SignalState.UNKNOWN, obs.state)
            assertEquals(mapOf("partial" to "certificates"), obs.detail)
        }
    }

    @Test
    fun certificatesAreReadOnlyForAListedPackage() {
        val env = thirdParty("com.android.vending")
        env.sms = "com.textra"
        env.facts = mapOf("com.textra" to PackageFacts(false, "com.android.vending", true))
        detect(env)
        assertEquals(0, env.certReads)
    }

    @Test
    fun aThirdPartyAppIsUnknownWithTheInstallerClassOnly() {
        assertEquals(mapOf("result" to "third_party", "installer" to "play"), detect(thirdParty("com.android.vending")).detail)
        assertEquals(mapOf("result" to "third_party", "installer" to "other"), detect(thirdParty("com.sec.android.app.samsungapps")).detail)
        assertEquals(mapOf("result" to "third_party", "installer" to "none"), detect(thirdParty(null)).detail)
        assertEquals(mapOf("result" to "third_party", "installer" to "unknown"), detect(thirdParty(null, known = false)).detail)
        assertEquals(SignalState.UNKNOWN, detect(thirdParty("com.android.vending")).state)
    }

    @Test
    fun withoutAValidListAThirdPartyAppSaysSoAndIsNeverDetected() {
        val env = SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certs = mapOf(evil to setOf(evilCert)))
        val none = detect(env, list = null)
        assertEquals(SignalState.UNKNOWN, none.state)
        assertEquals(mapOf("result" to "third_party", "installer" to "none", "reference" to "none"), none.detail)
        assertEquals(0, env.certReads)
        val expired = detect(env, listJson(listOf(Triple(evil, evilCert, "2026-12-01T00:00:00Z"))))
        assertEquals("none", expired.detail["reference"])
        assertEquals("a system app needs no list", mapOf("result" to "system"), detect(SmsEnv(), list = null).detail)
    }

    @Test
    fun aDefaultSmsAppThatIsNotVisibleIsPartial() {
        assertEquals(mapOf("partial" to "package"), detect(SmsEnv(sms = "com.hidden.app", facts = emptyMap())).detail)
        for (error in failures) {
            val obs = detect(SmsEnv(factsFailure = error))
            assertEquals(error.toString(), SignalState.UNKNOWN, obs.state)
            assertEquals(mapOf("partial" to "package"), obs.detail)
        }
    }

    @Test
    fun aFailedReadOfTelephonyOrOfTheDefaultSmsAppIsAnErrorNeverNotDetected() {
        for (error in failures) {
            for (env in listOf(SmsEnv(telephonyFailure = error), SmsEnv(smsFailure = error))) {
                val obs = detect(env)
                assertEquals(error.toString(), SignalState.ERROR, obs.state)
                assertEquals(emptyMap<String, String>(), obs.detail)
            }
        }
    }

    @Test
    fun theDefaultEnvironmentIsNeverAFalseClean() {
        val obs = SmsAppUntrustedDetector(MalwareListStore(), clock, DetectorsTest.FakeEnv()).detect(context)
        assertEquals(SignalState.ERROR, obs.state)
    }

    @Test
    fun noNameOrHashLeavesTheDetectorNorAnEvent() {
        val envs = listOf(
            SmsEnv(), SmsEnv(sms = null), SmsEnv(telephony = false), SmsEnv(sms = "com.hidden.app", facts = emptyMap()),
            thirdParty("com.android.vending"), thirdParty("com.sec.android.app.samsungapps"),
            SmsEnv(sms = evil, facts = mapOf(evil to PackageFacts(false, null, true)), certs = mapOf(evil to setOf(evilCert))),
        )
        val allowedKeys = setOf("result", "installer", "reference", "partial", "listVersion")
        val allowedValues = setOf(
            "no_telephony", "no_default", "system", "listed", "third_party", "play", "other", "none", "unknown", "package",
            "certificates", "2026-12-23.1",
        )
        for (env in envs) {
            val obs = detect(env)
            assertTrue(obs.detail.toString(), allowedKeys.containsAll(obs.detail.keys))
            assertTrue(obs.detail.toString(), allowedValues.containsAll(obs.detail.values))
            val text = obs.toString()
            for (secret in listOf(evil, "com.android.vending", "samsungapps", "com.hidden", "messaging", evilCert)) assertFalse(text, text.contains(secret))
            val codes = SentomaruSignalEvents.reasonCodes(obs.capabilityId, obs.detail)
            assertTrue(codes.toString(), SignalsCatalog.EVENT_REASON_CODES.getValue("sms_app_untrusted").containsAll(codes))
            assertTrue("raw codes are all listed", SignalsCatalog.EVENT_REASON_CODES.getValue("sms_app_untrusted")
                .containsAll(SentomaruSignalEvents.rawReasonCodes(obs.capabilityId, obs.detail)))
        }
    }

    @Test
    fun itIsInTheDeviceThreatGroupOnlyAndMatchesTheCatalog() {
        val ids = SignalsCollector.deviceThreatDetectors().map { it.capabilityId }
        assertTrue(ids.contains("sms_app_untrusted"))
        assertEquals(SignalsCatalog.DEVICE_THREAT_CAPABILITY_IDS, ids)
        for (group in listOf(SignalsCollector.defaultDetectors(), SignalsCollector.raspDetectors())) {
            assertFalse(group.any { it.capabilityId == "sms_app_untrusted" })
        }
        val definition = SignalsCatalog.CAPABILITIES.single { it.capabilityId == "sms_app_untrusted" }
        val detector = SmsAppUntrustedDetector()
        assertEquals(definition.version, detector.version)
        assertEquals(definition.budgetMs, detector.budgetMs)
        assertEquals(listOf("android"), definition.supportedPlatforms)
    }
}
