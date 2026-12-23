package br.com.ebees.sentomaru.protect

import com.google.gson.JsonParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/** F5 N1: the first real iOS cut (one `Info.plist` key, unsigned `.ipa`), on synthetic apps only; nothing is signed or installed. */
class IosProtectTest {
    @get:Rule val tmp = TemporaryFolder()

    private val xmlPlist = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>br.com.example.ios</string>
	<key>CFBundleVersion</key>
	<string>45</string>
	<key>CFBundleExecutable</key>
	<string>Runner</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<false/>
	</dict>
</dict>
</plist>
""".toByteArray()

    /** A binary plist with string entries only, 1-byte offsets and references (the shape Xcode writes for a small app). */
    private fun binaryPlist(extraPairs: Int = 0): ByteArray {
        val pairs = listOf("CFBundleIdentifier" to "br.com.example.ios", "CFBundleVersion" to "45", "CFBundleExecutable" to "Runner") +
            (0 until extraPairs).map { "K$it" to "v$it" }
        val n = pairs.size
        val body = ByteArrayOutputStream().apply { write("bplist00".toByteArray()) }
        val offsets = ArrayList<Int>()
        fun str(s: String) {
            offsets.add(body.size())
            if (s.length < 15) body.write(0x50 or s.length) else { body.write(0x5F); body.write(0x10); body.write(s.length) }
            body.write(s.toByteArray(Charsets.US_ASCII))
        }
        offsets.add(-1)
        pairs.forEach { str(it.first) }
        pairs.forEach { str(it.second) }
        offsets[0] = body.size()
        body.write(if (n < 15) 0xD0 or n else 0xDF)
        if (n >= 15) { body.write(0x10); body.write(n) }
        (1..n).forEach { body.write(it) }
        (n + 1..2 * n).forEach { body.write(it) }
        val table = body.size()
        val wide = table > 255
        offsets.forEach { if (wide) body.write(it shr 8); body.write(it and 0xFF) }
        val trailer = ByteArray(32)
        trailer[6] = if (wide) 2 else 1; trailer[7] = 1; trailer[15] = offsets.size.toByte(); trailer[30] = (table shr 8).toByte(); trailer[31] = table.toByte()
        body.write(trailer)
        return body.toByteArray()
    }

    private fun ipa(plist: ByteArray = xmlPlist): File {
        val file = File(tmp.newFolder(), "app.ipa")
        ZipOutputStream(file.outputStream()).use { z ->
            fun put(n: String, b: ByteArray, stored: Boolean = false) {
                val e = ZipEntry(n)
                if (stored) { e.method = ZipEntry.STORED; e.size = b.size.toLong(); e.compressedSize = b.size.toLong(); e.crc = java.util.zip.CRC32().also { it.update(b) }.value }
                z.putNextEntry(e); z.write(b); z.closeEntry()
            }
            put("Payload/Runner.app/Runner", ByteArray(5000) { (it % 251).toByte() })
            put("Payload/Runner.app/Info.plist", plist)
            put("Payload/Runner.app/_CodeSignature/CodeResources", "signature".toByteArray())
            put("Payload/Runner.app/embedded.mobileprovision", "profile".toByteArray(), stored = true)
            put("Payload/Runner.app/Frameworks/Lib.framework/Lib", ByteArray(300) { 7 })
            put("Payload/Runner.app/Frameworks/Lib.framework/_CodeSignature/CodeResources", "framework signature".toByteArray())
        }
        return file
    }

    private fun profile(controls: String = """"device-signals":{"version":"1","detectors":["dyld_injection","native_instrumentation"]}""") =
        tmp.newFile().apply {
            writeText("""{"schemaVersion":"1","kind":"protect","profileId":"fixture-protect",
                "scope":{"organization":"ebees","app":"exampleapp","environment":"hml"},"controls":{$controls}}""")
        }

    private fun run(vararg args: String): Triple<Int, String, String> {
        val out = StringBuilder(); val err = StringBuilder()
        val code = Cli.run(args.toList(), emptyMap(), { out.append(it) }, { err.append(it) })
        return Triple(code, out.toString(), err.toString())
    }

    private fun protect(input: File, profile: File = profile(), vararg more: String): Triple<Int, String, String> =
        run("--input", input.path, "--profile", profile.path, "--out", tmp.newFolder().path, *more)

    private fun outputOf(out: String) = File(JsonParser.parseString(out).asJsonObject.getAsJsonObject("output").get("path")?.asString ?: "")

    private fun protectedFile(input: File, outDir: File = tmp.newFolder(), profile: File = profile()): Pair<Int, File> {
        val code = Cli.run(listOf("--input", input.path, "--profile", profile.path, "--out", outDir.path), emptyMap(), { }, { })
        return code to File(outDir, "app.protected.ipa")
    }

    @Test fun writesTheKeyIntoAnXmlPlistAndChangesNothingElse() {
        val input = ipa()
        val inputBytes = input.readBytes()
        val (code, output) = protectedFile(input)
        assertEquals(0, code)
        assertTrue(inputBytes.contentEquals(input.readBytes()))
        val plist = ZipFile(output).use { z -> z.getInputStream(z.getEntry("Payload/Runner.app/Info.plist")).readAllBytes() }
        val parsed = IpaReader.parsePlist(plist.inputStream())
        assertEquals(listOf("native_instrumentation", "dyld_injection"), parsed[IosProtect.KEY])
        val old = IpaReader.parsePlist(xmlPlist.inputStream())
        for ((k, v) in old) assertEquals(k, v, parsed[k])
        // the original text is kept byte for byte around the inserted block
        val text = String(plist)
        assertTrue(text.startsWith(String(xmlPlist).substringBefore("</dict>\n</plist>")))
        assertTrue(text.endsWith("</dict>\n</plist>\n"))
        assertEquals("br.com.example.ios", parsed["CFBundleIdentifier"])
    }

    @Test fun dropsOnlyTheAppsOwnCodeSignatureAndCopiesEveryOtherEntryRaw() {
        val input = ipa()
        val (code, output) = protectedFile(input)
        assertEquals(0, code)
        val before = IpaWriter.entries(input).associateBy { it.name }
        val after = IpaWriter.entries(output).associateBy { it.name }
        assertEquals(before.keys - "Payload/Runner.app/_CodeSignature/CodeResources", after.keys)
        assertTrue(after.containsKey("Payload/Runner.app/Frameworks/Lib.framework/_CodeSignature/CodeResources"))
        for ((name, e) in after) {
            if (name == "Payload/Runner.app/Info.plist") continue
            val o = before.getValue(name)
            assertEquals(name, o.crc, e.crc); assertEquals(name, o.method, e.method)
            assertEquals(name, o.externalAttributes, e.externalAttributes)
        }
        ZipFile(input).use { a -> ZipFile(output).use { b ->
            for (name in after.keys - "Payload/Runner.app/Info.plist") assertArrayEquals(name, a.getInputStream(a.getEntry(name)).readAllBytes(), b.getInputStream(b.getEntry(name)).readAllBytes())
        } }
    }

    @Test fun keepsUnixModesOfTheEntriesItDoesNotEdit() {
        val input = ipa()
        // give the executable the mode a real IPA has (0755 regular file) by patching its central record
        val bytes = input.readBytes()
        val name = "Payload/Runner.app/Runner".toByteArray()
        var at = -1
        for (i in 0 until bytes.size - 46) if (bytes[i] == 0x50.toByte() && bytes[i + 1] == 0x4b.toByte() && bytes[i + 2] == 1.toByte() && bytes[i + 3] == 2.toByte() &&
            bytes.copyOfRange(i + 46, i + 46 + name.size).contentEquals(name) && bytes[i + 28].toInt() == name.size) { at = i; break }
        assertTrue(at > 0)
        val attr = (0x81ED.toLong() shl 16)
        for (k in 0 until 4) bytes[at + 38 + k] = ((attr shr (8 * k)) and 0xFF).toByte()
        input.writeBytes(bytes)
        val (code, output) = protectedFile(input)
        assertEquals(0, code)
        assertEquals(attr, IpaWriter.entries(output).single { it.name == "Payload/Runner.app/Runner" }.externalAttributes)
    }

    @Test fun extendsABinaryPlistInPlaceAndKeepsEveryOldObject() {
        val plist = binaryPlist()
        val (code, output) = protectedFile(ipa(plist))
        assertEquals(0, code)
        val edited = ZipFile(output).use { z -> z.getInputStream(z.getEntry("Payload/Runner.app/Info.plist")).readAllBytes() }
        assertEquals("bplist00", String(edited, 0, 8))
        val parsed = IpaReader.parsePlist(edited.inputStream())
        assertEquals(listOf("native_instrumentation", "dyld_injection"), parsed[IosProtect.KEY])
        assertEquals("br.com.example.ios", parsed["CFBundleIdentifier"])
        assertEquals(4, parsed.size)
        // the old objects (everything before the old offset table) are the same bytes
        val oldTable = plist.size - 32 - 11
        assertArrayEquals(plist.copyOfRange(0, oldTable - 0), edited.copyOfRange(0, oldTable))
    }

    @Test fun aBinaryPlistWithTheLongDictionaryHeaderIsExtendedToo() {
        val plist = binaryPlist(extraPairs = 12) // 15 pairs: the dictionary length moves to the extended form
        val edited = PlistEdit.addStringList(plist, IosProtect.KEY, listOf("binary_integrity"))
        val parsed = IpaReader.parsePlist(edited.bytes.inputStream())
        assertEquals(16, parsed.size)
        assertEquals(listOf("binary_integrity"), parsed[IosProtect.KEY])
        assertEquals("v11", parsed["K11"])
    }

    @Test fun aBinaryPlistWithNoRoomInItsReferencesIsRefusedInsteadOfCorrupted() {
        val full = binaryPlist(extraPairs = 124) // 127 pairs: 255 objects, and 1-byte references stop at 256
        val e = runCatching { PlistEdit.addStringList(full, IosProtect.KEY, listOf("binary_integrity")) }
        assertEquals(ErrorCode.APP_INCOMPATIBLE, (e.exceptionOrNull() as ProtectException).error)
    }

    @Test fun refusesWhenTheAppAlreadyDeclaresTheKey() {
        val plist = String(xmlPlist).replace("</dict>\n</plist>", "<key>SentomaruDeviceSignals</key><array><string>x</string></array></dict></plist>").toByteArray()
        val (code, _, err) = protect(ipa(plist))
        assertEquals(err, 5, code)
        assertEquals("app-incompatible", JsonParser.parseString(err).asJsonObject.get("code").asString)
    }

    @Test fun reportsAnUnsignedOutputAndNeverClaimsSigningOrProtection() {
        val outDir = tmp.newFolder()
        val (code, out, err) = run("--input", ipa().path, "--profile", profile().path, "--out", outDir.path)
        assertEquals(err, 0, code)
        val report = JsonParser.parseString(out).asJsonObject
        assertFalse(report.getAsJsonObject("output").get("signed").asBoolean)
        assertTrue(report.getAsJsonObject("output").get("signingCertSha256").isJsonNull)
        assertEquals("none", report.getAsJsonObject("signing").get("mode").asString)
        assertEquals("skipped", report.getAsJsonObject("signing").get("status").asString)
        assertEquals("not-registered", report.getAsJsonObject("registration").get("status").asString)
        assertEquals("N1", report.getAsJsonObject("iosChanges").get("level").asString)
        assertEquals("hml-only", report.getAsJsonObject("iosChanges").get("environment").asString)
        val warnings = report.getAsJsonArray("warnings").map { it.asJsonObject.get("code").asString }
        assertTrue(warnings.containsAll(listOf("output-unsigned", "device-signals-needs-sdk", "ipa-run-not-registered")))
        assertNull(report.get("protectionReport"))
        assertTrue(File(outDir, "app.protected.ipa").isFile)
        assertEquals(report.getAsJsonObject("output").get("sha256").asString,
            java.security.MessageDigest.getInstance("SHA-256").digest(File(outDir, "app.protected.ipa").readBytes()).joinToString("") { "%02x".format(it) })
    }

    @Test fun theOutputReadsBackAsAnIpaWithTheSameIdentity() {
        val input = ipa()
        val (code, output) = protectedFile(input)
        assertEquals(0, code)
        val a = IpaReader.read(input); val b = IpaReader.read(output)
        assertEquals(a.bundleId, b.bundleId); assertEquals(a.executable, b.executable); assertEquals(a.frameworks, b.frameworks)
        assertEquals(a.hasProvisioningProfile, b.hasProvisioningProfile); assertNotNull(b.sha256)
    }

    @Test fun refusesEveryControlOtherThanSupportedIosControls() {
        for (c in listOf(""""ui-shield":{"version":"1"}""", """"runtime-injection":{"version":"1","enrollmentUrl":"https://api.example/enroll"}""")) {
            val (code, _, err) = protect(ipa(), profile(c))
            assertEquals(err, 4, code)
            assertEquals("control-not-available", JsonParser.parseString(err).asJsonObject.get("code").asString)
        }
        val (code, _, err) = protect(ipa(), profile(""""device-signals":{"version":"1","detectors":["native_instrumentation"]},"ui-shield":{"version":"1"}"""))
        assertEquals(err, 4, code)
    }

    @Test fun refusesAnInvalidDetectorList() {
        for (list in listOf("[]", """["debugger_attached"]""", """["dyld_injection","dyld_injection"]""", """"dyld_injection"""", "[1]", """["native_instrumentation","binary_integrity","jailbreak_artifacts","dyld_injection","x"]""")) {
            val (code, _, err) = protect(ipa(), profile(""""device-signals":{"version":"1","detectors":$list}"""))
            assertEquals("$list $err", 4, code)
            assertEquals(list, "profile-format", JsonParser.parseString(err).asJsonObject.get("code").asString)
        }
        val (code, _, err) = protect(ipa(), profile(""""device-signals":{"version":"1","detectors":["dyld_injection"],"extra":1}"""))
        assertEquals(err, 4, code)
        assertEquals(4, run("--input", ipa().path, "--profile", profile(""""device-signals":{"version":"2","detectors":["dyld_injection"]}""").path, "--out", tmp.newFolder().path).first)
    }

    @Test fun onlySignNoneAndOnlyAnIpaAreWritten() {
        val (code, _, err) = protect(ipa(), profile(), "--sign", "keystore", "--keystore", "k", "--key-alias", "a")
        assertEquals(err, 2, code)
        assertEquals(2, run("--input", ipa().path, "--profile", profile().path, "--out", tmp.newFolder().path, "--sign", "none", "--lab-unregistered").first)
    }

    @Test fun theOutputNeverOverwritesTheInput() {
        val input = ipa()
        val before = input.readBytes()
        val (code, _, _) = run("--input", input.path, "--profile", profile().path, "--out", input.parentFile.path)
        assertEquals(0, code)
        assertTrue(before.contentEquals(input.readBytes()))
        assertTrue(File(input.parentFile, "app.protected.ipa").isFile)
    }

    @Test fun anInputWithoutInfoPlistLeavesNoOutput() {
        val file = tmp.newFile("broken.ipa")
        ZipOutputStream(file.outputStream()).use { z -> z.putNextEntry(ZipEntry("Payload/Runner.app/Runner")); z.write(1); z.closeEntry() }
        val outDir = tmp.newFolder()
        val (code, _, err) = run("--input", file.path, "--profile", profile().path, "--out", outDir.path)
        assertEquals(err, 3, code)
        assertEquals(emptyList<String>(), outDir.list { _, n -> n.endsWith(".ipa") || n.endsWith(".part") }!!.toList())
    }

    @Test fun theDetectorIdsAreTheOnesTheIosSdkReads() {
        val swift = File("../../ios/Sources/Sentomaru/DeviceSignalsConfig.swift")
        assertTrue(swift.absolutePath, swift.isFile)
        val text = swift.readText()
        val ids = Regex("""static let ids = \[([^\]]*)]""").find(text)!!.groupValues[1].split(",").map { it.trim().trim('"') }
        assertEquals(ids, IosProtect.DETECTORS)
        assertTrue(text.contains("""static let infoKey = "${IosProtect.KEY}""""))
    }

    @Test fun networkPinningWritesNsPinnedDomainsInXmlAndBinaryPlistsAndPreservesAts() {
        val exp = java.time.LocalDate.now(java.time.ZoneOffset.UTC).plusDays(90).toString()
        val pin1 = "sha256/" + java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val pin2 = "sha256/" + java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
        val prof = File(tmp.newFolder(), "pin-profile.json").apply {
            writeText("""
                {"schemaVersion":"1","kind":"protect","profileId":"ios-pin",
                 "scope":{"organization":"ebees","app":"ios","environment":"hml"},
                 "controls":{
                   "device-signals":{"version":"1","detectors":["native_instrumentation"]},
                   "network-pinning":{"version":"1","expiration":"$exp","domains":[
                     {"host":"api.example.com","includeSubdomains":true,"pins":["$pin1"],"backupPins":["$pin2"]}
                   ]}
                 }}
            """.trimIndent())
        }
        for (plistBytes in listOf(xmlPlist, binaryPlist())) {
            val outDir = tmp.newFolder()
            val (code, stdout, err) = run("--input", ipa(plistBytes).path, "--profile", prof.path, "--out", outDir.path)
            assertEquals(err, 0, code)
            val rep = JsonParser.parseString(stdout).asJsonObject
            assertEquals(2, rep.getAsJsonArray("controls").size())
            // w220-5 (owner, 21/12/2026): the ATS pin-set has no expiration, and the warning says so.
            val atsWarning = rep.getAsJsonArray("warnings").map { it.asJsonObject }.single { it.get("code").asString == "ios-pinning-ats-scope" }
            assertTrue(atsWarning.toString(), atsWarning.get("detail").asString.contains("no expiration"))
            assertTrue(atsWarning.toString(), atsWarning.get("detail").asString.contains("until the app is updated"))
            val protectedIpa = File(outDir, "app.protected.ipa")
            val read = IpaReader.read(protectedIpa)
            assertEquals(listOf("api.example.com"), read.ats.pinnedDomains)
            // Verify existing NSAllowsArbitraryLoads was preserved on xmlPlist
            if (plistBytes === xmlPlist) {
                ZipFile(protectedIpa).use { z ->
                    val parsed = IpaReader.parsePlist(z.getInputStream(z.getEntry("Payload/Runner.app/Info.plist")))
                    val ats = parsed["NSAppTransportSecurity"] as Map<*, *>
                    assertEquals(false, ats["NSAllowsArbitraryLoads"])
                    assertEquals(listOf("native_instrumentation"), parsed[IosProtect.KEY])
                }
            }
        }
    }

    @Test fun networkPinningRefusesAppWithExistingNsPinnedDomains() {
        val withExistingPins = """<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>br.com.example.ios</string>
  <key>CFBundleVersion</key><string>45</string>
  <key>CFBundleExecutable</key><string>Runner</string>
  <key>NSAppTransportSecurity</key><dict>
    <key>NSPinnedDomains</key><dict/>
  </dict>
</dict></plist>""".toByteArray()
        val exp = java.time.LocalDate.now(java.time.ZoneOffset.UTC).plusDays(90).toString()
        val pin1 = "sha256/" + java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val pin2 = "sha256/" + java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
        val prof = File(tmp.newFolder(), "pin-only.json").apply {
            writeText("""
                {"schemaVersion":"1","kind":"protect","profileId":"ios-pin",
                 "scope":{"organization":"ebees","app":"ios","environment":"hml"},
                 "controls":{"network-pinning":{"version":"1","expiration":"$exp","domains":[
                   {"host":"api.example.com","includeSubdomains":false,"pins":["$pin1"],"backupPins":["$pin2"]}
                 ]}}}
            """.trimIndent())
        }
        val (code, _, err) = run("--input", ipa(withExistingPins).path, "--profile", prof.path, "--out", tmp.newFolder().path)
        assertEquals(err, ErrorCode.APP_INCOMPATIBLE.exit, code)
        assertEquals("app-incompatible", JsonParser.parseString(err).asJsonObject.get("code").asString)
    }
}
