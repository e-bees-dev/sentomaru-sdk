package br.com.ebees.sentomaru.protect

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** G-03g1: `protect --dry-run` over a synthetic IPA (zip with a plist, no app content). */
class IpaReaderTest {
    @get:Rule val tmp = TemporaryFolder()

    private val xmlPlist = """<?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>CFBundleIdentifier</key><string>br.com.example.ios</string>
          <key>CFBundleShortVersionString</key><string>1.2.3</string>
          <key>CFBundleVersion</key><string>45</string>
          <key>MinimumOSVersion</key><string>15.0</string>
          <key>CFBundleExecutable</key><string>Runner</string>
        </dict></plist>""".trimIndent().toByteArray()

    /** A binary plist (`bplist00`) with the same five string entries, built with 1-byte offsets and references. */
    private fun binaryPlist(): ByteArray {
        val pairs = listOf("CFBundleIdentifier" to "br.com.example.ios", "CFBundleShortVersionString" to "1.2.3",
            "CFBundleVersion" to "45", "MinimumOSVersion" to "15.0", "CFBundleExecutable" to "Runner")
        val body = ByteArrayOutputStream().apply { write("bplist00".toByteArray()) }
        val offsets = ArrayList<Int>()
        fun str(s: String) {
            offsets.add(body.size())
            if (s.length < 15) body.write(0x50 or s.length) else { body.write(0x5F); body.write(0x10); body.write(s.length) }
            body.write(s.toByteArray(Charsets.US_ASCII))
        }
        // object 0 = the dictionary (written last, but its offset is slot 0), 1..5 keys, 6..10 values
        offsets.add(-1)
        pairs.forEach { str(it.first) }
        pairs.forEach { str(it.second) }
        offsets[0] = body.size()
        body.write(0xD0 or pairs.size)
        (1..5).forEach { body.write(it) }
        (6..10).forEach { body.write(it) }
        val table = body.size()
        offsets.forEach { body.write(it) }
        val trailer = ByteArray(32)
        trailer[6] = 1; trailer[7] = 1; trailer[15] = offsets.size.toByte(); trailer[23] = 0; trailer[31] = table.toByte()
        body.write(trailer)
        return body.toByteArray()
    }

    private fun ipa(name: String = "app.ipa", plist: ByteArray? = xmlPlist, extra: List<String> = emptyList(), app: String = "Runner.app"): File {
        val file = tmp.newFile(name)
        ZipOutputStream(file.outputStream()).use { z ->
            fun put(n: String, b: ByteArray) { z.putNextEntry(ZipEntry(n)); z.write(b); z.closeEntry() }
            put("Payload/$app/Runner", byteArrayOf(1))
            if (plist != null) put("Payload/$app/Info.plist", plist)
            extra.forEach { put("Payload/$app/$it", byteArrayOf(0)) }
        }
        return file
    }

    private fun profile() = tmp.newFile().apply {
        writeText("""{"schemaVersion":"1","kind":"protect","profileId":"fixture-protect",
            "scope":{"organization":"ebees","app":"exampleapp","environment":"hml"},"controls":{"runtime-injection":{"version":"1","enrollmentUrl":"https://api.example/enroll"}}}""")
    }

    private fun run(vararg args: String): Triple<Int, String, String> {
        val out = StringBuilder(); val err = StringBuilder()
        val code = Cli.run(args.toList(), emptyMap(), { out.append(it) }, { err.append(it) })
        return Triple(code, out.toString(), err.toString())
    }

    private fun dry(input: File) = arrayOf("--input", input.path, "--profile", profile().path, "--out", tmp.newFolder().path, "--dry-run")

    @Test fun reportsXmlPlistFactsAndFrameworks() {
        val file = ipa(extra = listOf("Frameworks/SentomaruCore.framework/SentomaruCore", "Frameworks/App.framework/App", "embedded.mobileprovision"))
        val (code, out, err) = run(*dry(file))
        assertEquals(err, 0, code)
        val report = JsonParser.parseString(out).asJsonObject
        val input = report.getAsJsonObject("input")
        assertEquals("ipa", input.get("kind").asString)
        assertEquals("br.com.example.ios", input.get("bundleId").asString)
        assertEquals("1.2.3", input.get("shortVersion").asString)
        assertEquals("15.0", input.get("minimumOsVersion").asString)
        assertEquals(listOf("App.framework", "SentomaruCore.framework"), input.getAsJsonArray("frameworks").map { it.asString })
        assertTrue(input.get("sentomaruFramework").asBoolean)
        assertTrue(input.get("hasProvisioningProfile").asBoolean)
        assertEquals(listOf("ipa-controls-not-evaluated"), report.getAsJsonArray("warnings").map { it.asJsonObject.get("code").asString })
        assertTrue(report.getAsJsonArray("controls").isEmpty)
    }

    @Test fun readsABinaryPlistLikeTheXmlOne() {
        assertEquals(IpaReader.parsePlist(xmlPlist.inputStream()), IpaReader.parsePlist(binaryPlist().inputStream()))
        val (code, out, err) = run(*dry(ipa(plist = binaryPlist())))
        assertEquals(err, 0, code)
        assertEquals("br.com.example.ios", JsonParser.parseString(out).asJsonObject.getAsJsonObject("input").get("bundleId").asString)
    }

    @Test fun warnsWhenNoSdkFrameworkIsEmbedded() {
        val (_, out, _) = run(*dry(ipa()))
        val report = JsonParser.parseString(out).asJsonObject
        assertFalse(report.getAsJsonObject("input").get("sentomaruFramework").asBoolean)
        assertTrue(report.getAsJsonArray("warnings").any { it.asJsonObject.get("code").asString == "ipa-sdk-framework-absent" })
    }

    @Test fun aRealRunOfAnIpaWithAControlThatIsNotBuiltForIosIsRefused() {
        val (code, _, err) = run("--input", ipa().path, "--profile", profile().path, "--out", tmp.newFolder().path, "--sign", "none")
        assertEquals(err, 4, code)
        assertEquals("control-not-available", JsonParser.parseString(err).asJsonObject.get("code").asString)
    }

    @Test fun refusesWhatIsNotAnIpa() {
        fun inputFormat(file: File) {
            val (code, _, err) = run(*dry(file))
            assertEquals(err, 3, code)
            assertEquals("input-format", JsonParser.parseString(err).asJsonObject.get("code").asString)
        }
        inputFormat(tmp.newFile("notzip.ipa").apply { writeText("not a zip") })
        inputFormat(ipa("noplist.ipa", plist = null))
        inputFormat(ipa("noid.ipa", plist = "<plist><dict><key>A</key><string>b</string></dict></plist>".toByteArray()))
        inputFormat(ipa("odd.ipa", plist = "<plist><dict><key>A</key></dict></plist>".toByteArray()))
        inputFormat(ipa("truncated.ipa", plist = binaryPlist().copyOf(30)))
        val two = tmp.newFile("two.ipa")
        ZipOutputStream(two.outputStream()).use { z ->
            listOf("A.app", "B.app").forEach { z.putNextEntry(ZipEntry("Payload/$it/Info.plist")); z.write(xmlPlist); z.closeEntry() }
        }
        inputFormat(two)
        val slip = tmp.newFile("slip.ipa")
        ZipOutputStream(slip.outputStream()).use { z -> z.putNextEntry(ZipEntry("Payload/../x")); z.closeEntry() }
        inputFormat(slip)
    }

    @Test fun doesNotResolveExternalEntities() {
        val xxe = """<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY x SYSTEM "file:///etc/hostname">]>
            <plist><dict><key>CFBundleIdentifier</key><string>&x;</string></dict></plist>""".toByteArray()
        val (code, out, _) = run(*dry(ipa(plist = xxe)))
        if (code == 0) assertEquals("", JsonParser.parseString(out).asJsonObject.getAsJsonObject("input").get("bundleId").asString.trim())
        else assertEquals(3, code)
    }

    // F5: `.xcarchive` and the identity facts of the embedded provisioning profile (read only, synthetic fixtures).

    private fun profileBytes(entitlements: String, extra: String = ""): ByteArray =
        (byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x02) + """<?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>$extra<key>Entitlements</key><dict>$entitlements</dict></dict></plist>""".toByteArray() +
            byteArrayOf(0x05, 0x00, 0x30)).let { it }

    private val devEntitlements = """<key>application-identifier</key><string>FIXTURE1.br.com.example.ios</string>
        <key>com.apple.developer.team-identifier</key><string>FIXTURE1</string>
        <key>com.apple.developer.devicecheck.appattest-environment</key><string>development</string>
        <key>get-task-allow</key><true/>"""

    private fun archive(app: String = "Runner.app", profile: ByteArray? = null, symlink: Boolean = false): File {
        val root = tmp.newFolder("MyApp.xcarchive")
        val appDir = File(root, "Products/Applications/$app").apply { mkdirs() }
        File(appDir, "Info.plist").writeBytes(xmlPlist)
        File(appDir, "Runner").writeBytes(byteArrayOf(1))
        File(appDir, "Frameworks/SentomaruCore.framework").mkdirs()
        File(appDir, "Frameworks/SentomaruCore.framework/SentomaruCore").writeBytes(byteArrayOf(2))
        if (profile != null) File(appDir, "embedded.mobileprovision").writeBytes(profile)
        if (symlink) java.nio.file.Files.createSymbolicLink(File(appDir, "link").toPath(), File("/etc/hostname").toPath())
        return root
    }

    @Test fun readsAnXcarchiveLikeAnIpaAndReportsTheProfileIdentity() {
        val dev = profileBytes(devEntitlements, "<key>ProvisionedDevices</key><array><string>00000000-0000000000000000</string></array>")
        val (code, out, err) = run(*dry(archive(profile = dev)))
        assertEquals(err, 0, code)
        val input = JsonParser.parseString(out).asJsonObject.getAsJsonObject("input")
        assertEquals("xcarchive", input.get("kind").asString)
        assertEquals("br.com.example.ios", input.get("bundleId").asString)
        assertTrue(input.get("sentomaruFramework").asBoolean)
        val prov = input.getAsJsonObject("provisioning")
        assertTrue(prov.get("readable").asBoolean)
        assertEquals("FIXTURE1", prov.get("teamId").asString)
        assertEquals("FIXTURE1.br.com.example.ios", prov.get("applicationIdentifier").asString)
        assertEquals("development", prov.get("appAttestEnvironment").asString)
        assertEquals("development-or-ad-hoc", prov.get("distribution").asString)
        assertTrue(prov.get("getTaskAllow").asBoolean)
        assertTrue(prov.get("matchesBundleId").asBoolean)
        assertFalse(out.contains("00000000-0000000000000000"))
    }

    @Test fun theSameArchiveHasTheSameDigestAndAChangedFileChangesIt() {
        val a = archive(profile = null)
        val first = IpaReader.read(a).sha256
        assertEquals(first, IpaReader.read(a).sha256)
        File(a, "Products/Applications/Runner.app/Runner").writeBytes(byteArrayOf(9))
        assertFalse(first == IpaReader.read(a).sha256)
    }

    @Test fun anIpaReportsTheProfileAndAMismatchOfBundleIdIsVisible() {
        val prof = profileBytes("""<key>application-identifier</key><string>FIXTURE1.br.com.other</string>
            <key>com.apple.developer.team-identifier</key><string>FIXTURE1</string>""")
        val file = tmp.newFile("p.ipa")
        ZipOutputStream(file.outputStream()).use { z ->
            fun put(n: String, b: ByteArray) { z.putNextEntry(ZipEntry(n)); z.write(b); z.closeEntry() }
            put("Payload/Runner.app/Info.plist", xmlPlist)
            put("Payload/Runner.app/embedded.mobileprovision", prof)
        }
        val facts = IpaReader.read(file)
        assertEquals("ipa", facts.kind)
        assertEquals(false, facts.provisioning!!.matchesBundleId)
        assertEquals("app-store", facts.provisioning!!.distribution)
        assertEquals(null, facts.provisioning!!.appAttestEnvironment)
    }

    @Test fun anUnreadableProfileIsReportedAsSuch() {
        assertFalse(IpaReader.provisioning(byteArrayOf(1, 2, 3), "a.b").readable)
        assertFalse(IpaReader.provisioning(null, "a.b").readable)
        assertFalse(IpaReader.provisioning("<?xml <plist><dict>".toByteArray(), "a.b").readable)
        val facts = IpaReader.read(archive(profile = byteArrayOf(1, 2, 3)))
        assertFalse(facts.hasProvisioningProfile.not())
        assertFalse(facts.provisioning!!.readable)
    }

    @Test fun wildcardProfilesMatchByPrefix() {
        fun matches(appId: String) = IpaReader.provisioning(profileBytes("<key>application-identifier</key><string>$appId</string>"), "br.com.example.ios").matchesBundleId
        assertEquals(true, matches("T.*"))
        assertEquals(true, matches("T.br.com.example.*"))
        assertEquals(false, matches("T.br.org.*"))
    }

    @Test fun refusesAnArchiveWithASymbolicLinkOrNoApp() {
        val (code, _, err) = run(*dry(archive(symlink = true)))
        assertEquals(err, 3, code)
        assertEquals("input-format", JsonParser.parseString(err).asJsonObject.get("code").asString)
        val empty = tmp.newFolder("Empty.xcarchive")
        val (code2, _, err2) = run(*dry(empty))
        assertEquals(err2, 3, code2)
    }

    @Test fun aRealRunOfAnXcarchiveIsAUsageError() {
        val (code, _, err) = run("--input", archive().path, "--profile", profile().path, "--out", tmp.newFolder().path, "--sign", "none")
        assertEquals(err, 2, code)
    }

    @Test fun dryRunListsWhatWouldChangeAndAppliesNothing() {
        val file = ipa()
        val before = file.readBytes()
        val prof = tmp.newFile().apply {
            writeText("""{"schemaVersion":"1","kind":"protect","profileId":"fixture-protect",
            "scope":{"organization":"ebees","app":"exampleapp","environment":"hml"},"controls":{"runtime-injection":{"version":"1","enrollmentUrl":"https://api.example/enroll"}}}""")
        }
        val (code, out, err) = run("--input", file.path, "--profile", prof.path, "--out", tmp.newFolder().path, "--dry-run")
        assertEquals(err, 0, code)
        val plan = JsonParser.parseString(out).asJsonObject.getAsJsonObject("iosPlan")
        assertFalse(plan.get("applied").asBoolean)
        val change = plan.getAsJsonArray("changes").single().asJsonObject
        assertEquals("not-available-on-ios", change.get("action").asString)
        assertTrue(plan.getAsJsonArray("unchanged").any { it.asString == "entitlements" })
        assertTrue(before.contentEquals(file.readBytes()))
    }

    @Test fun planForPinningSetsPlistKeyAndRemovesSignatureOnlyForIpa() {
        val ipaFacts = IpaReader.read(ipa())
        val p = IosPlan.plan(ipaFacts, listOf("network-pinning", "device-signals"))
        assertEquals(listOf("blocked", "would-set", "would-remove"), p.map { it["action"] }.let { listOf(it[0], it[1], it[2]) })
        assertTrue(p.all { it["applied"] == false })
        val a = IosPlan.plan(IpaReader.read(archive()), listOf("network-pinning"))
        assertEquals(listOf("would-set"), a.map { it["action"] })
        assertEquals("Products/Applications/Runner.app/Info.plist", a[0]["path"])
    }

    private val atsPlist = """<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>CFBundleIdentifier</key><string>br.com.example.ios</string>
          <key>NSAppTransportSecurity</key><dict>
            <key>NSAllowsArbitraryLoads</key><false/>
            <key>NSExceptionDomains</key><dict><key>legacy.example.com</key><dict/></dict>
            <key>NSPinnedDomains</key><dict><key>api.example.com</key><dict/><key>a.example.com</key><dict/></dict>
          </dict></dict></plist>""".toByteArray()

    @Test fun readsAppTransportSecurityFacts() {
        val facts = IpaReader.read(ipa(plist = atsPlist))
        assertTrue(facts.ats.present)
        assertEquals(false, facts.ats.allowsArbitraryLoads)
        assertEquals(listOf("a.example.com", "api.example.com"), facts.ats.pinnedDomains)
        assertEquals(1, facts.ats.exceptionDomainCount)
        assertFalse(IpaReader.read(ipa("plain.ipa")).ats.present)
    }

    @Test fun planReplacesExistingPinsAndNamesTheReportLines() {
        val p = IosPlan.plan(IpaReader.read(ipa(plist = atsPlist)), listOf("network-pinning"))
        assertEquals("would-replace", p[0]["action"])
        assertEquals(listOf("a.example.com", "api.example.com"), p[0]["existingPinnedDomains"])
        assertEquals(listOf("network-pinning-configured", "network-pinning-effect"), p[0]["proposedReportLines"])
    }

    @Test fun reportsProfileEntitlementNamesButNotValues() {
        val facts = IpaReader.read(archive(profile = profileBytes(devEntitlements)))
        assertEquals(listOf("application-identifier", "com.apple.developer.devicecheck.appattest-environment",
            "com.apple.developer.team-identifier", "get-task-allow"), facts.provisioning!!.entitlementKeys)
    }

    private fun strings(e: com.google.gson.JsonElement, out: MutableList<String> = ArrayList()): List<String> {
        when {
            e.isJsonPrimitive && e.asJsonPrimitive.isString -> out.add(e.asString)
            e.isJsonObject -> e.asJsonObject.entrySet().forEach { strings(it.value, out) }
            e.isJsonArray -> e.asJsonArray.forEach { strings(it, out) }
        }
        return out
    }

    @Test fun iosDryRunEmitsTheReportFieldsWithNothingApplied() {
        val (code, out, err) = run(*dry(ipa()))
        assertEquals(err, 0, code)
        val block = JsonParser.parseString(out).asJsonObject.getAsJsonObject("protectionReport")
        assertFalse(block.get("isProtectionReport").asBoolean)
        assertTrue(block.getAsJsonArray("appliedControls").isEmpty)
        val declared = block.getAsJsonArray("declaredControls").single().asJsonObject
        assertEquals("ios-post-build-dry-run", declared.get("id").asString)
        assertFalse(declared.get("applied").asBoolean)
        assertEquals("CLI pós-build (Android); iOS por SDK, CLI em desenvolvimento", block.get("commercialLimit").asString)
        val ids = block.getAsJsonArray("notVerified").map { it.asJsonObject.get("id").asString }
        assertEquals(ids.size, ids.toSet().size)
        assertTrue("ios-no-change" in ids && "ios-controls-not-applied" in ids)
    }

    /** Honesty: no sentence of the iOS dry-run report (the block, the plan, the warnings) claims a re-signing, a change or a protection. */
    @Test fun noSentenceOfTheIosReportClaimsResigningOrProtection() {
        val prof = tmp.newFile().apply {
            writeText("""{"schemaVersion":"1","kind":"protect","profileId":"fixture-protect",
            "scope":{"organization":"ebees","app":"exampleapp","environment":"hml"},"controls":{"runtime-injection":{"version":"1","enrollmentUrl":"https://api.example/enroll"}}}""")
        }
        val forbidden = Regex("""(?i)(re-?signed|reassinad|re-?sign(ing)? (done|complete)|\bprotegid|\bprotected\b|\bsecured\b|\bhardened\b|\bblindad|\bsafe\b|\bcertified\b|\bpatched\b|\binjected\b)""")
        for (file in listOf(ipa("h1.ipa"), archive())) {
            val (code, out, err) = run("--input", file.path, "--profile", prof.path, "--out", tmp.newFolder().path, "--dry-run")
            assertEquals(err, 0, code)
            val report = JsonParser.parseString(out).asJsonObject
            val sentences = strings(report.getAsJsonObject("protectionReport")) + strings(report.getAsJsonObject("iosPlan")) + strings(report.getAsJsonArray("warnings"))
            val negation = Regex("""(?i)\b(não|nenhum|nem|not|never)\b""")
            // A claim word may appear only in a negated sentence ("não foi alterado nem reassinado").
            sentences.filter { forbidden.containsMatchIn(it) }.forEach { assertTrue("claim without negation: $it", negation.containsMatchIn(it)) }
            // "applied" in a sentence only ever comes negated.
            sentences.filter { Regex("""(?i)\baplicad|\bapplied\b""").containsMatchIn(it) }.forEach {
                assertTrue("applied must be negated: $it", Regex("""(?i)(não|nenhum|only|not|never)""").containsMatchIn(it))
            }
            assertTrue(strings(report.getAsJsonObject("protectionReport")).any { it.contains("não foi alterado nem reassinado") })
        }
    }
}
