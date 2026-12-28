package br.com.ebees.sentomaru.protect

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * w246: `sbom --platform ios` and `declare --platform ios` over synthetic IPAs (zips with plists, no app code) and a loopback
 * stand-in of the API. What it does not prove: an `.ipa` exported by Xcode, or the real API.
 */
class IosSbomDeclareTest {
    @get:Rule val tmp = TemporaryFolder()

    private lateinit var server: HttpServer
    private val seen = CopyOnWriteArrayList<Pair<String, ByteArray>>()
    private val cert = "ab".repeat(32)
    private val root = "Payload/Runner.app/"

    @Before fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { x ->
            seen += x.requestURI.path to x.requestBody.readBytes()
            val answer = """{"id":"build-1"}""".toByteArray()
            x.sendResponseHeaders(201, answer.size.toLong())
            x.responseBody.use { it.write(answer) }
        }
        server.start()
    }

    @After fun stop() = server.stop(0)

    private fun plist(id: String?, short: String?, build: String?, extra: String = "") = buildString {
        append("<plist version=\"1.0\"><dict>")
        listOf("CFBundleIdentifier" to id, "CFBundleShortVersionString" to short, "CFBundleVersion" to build)
            .forEach { (k, v) -> if (v != null) append("<key>$k</key><string>$v</string>") }
        append(extra).append("</dict></plist>")
    }

    private val signed = mapOf("${root}Info.plist" to plist("br.com.example.ios", "1.2.3", "45"), "${root}Runner" to "x",
        "${root}_CodeSignature/CodeResources" to "x")
    private val embedded = mapOf(
        "${root}Frameworks/Alamofire.framework/Info.plist" to plist("org.alamofire.Alamofire", "5.9.1", "1"),
        "${root}Frameworks/Alamofire.framework/Alamofire" to "x",
        "${root}Frameworks/NoPlist.framework/NoPlist" to "x",
        "${root}Frameworks/libswiftCore.dylib" to "x",
        "${root}PlugIns/Share.appex/Info.plist" to plist("br.com.example.ios.share", "1.2.3", "45"),
        "${root}PlugIns/Share.appex/Frameworks/Inner.framework/Info.plist" to plist("a.b", "not a version!", "7"))

    private fun ipa(entries: Map<String, String>, name: String = "app-${System.nanoTime()}.ipa"): File = tmp.newFile(name).apply {
        ZipOutputStream(outputStream()).use { z -> entries.forEach { (n, b) -> z.putNextEntry(ZipEntry(n)); z.write(b.toByteArray()); z.closeEntry() } }
    }

    private class Result(val exit: Int, val out: String, val err: String)

    private fun cli(vararg args: String): Result {
        val out = StringBuilder(); val err = StringBuilder()
        val env = mapOf("SENTOMARU_API" to "http://127.0.0.1:${server.address.port}", "SENTOMARU_BUILDER_TOKEN" to "fixture")
        return Result(Cli.run(args.toList(), env, { out.append(it).append('\n') }, { err.append(it).append('\n') }), out.toString(), err.toString())
    }

    private fun sbom(ipa: File, out: File = tmp.root.resolve("bom-${System.nanoTime()}.json")) =
        cli("sbom", "--platform", "ios", "--ipa", ipa.path, "--out", out.path) to out

    private fun declare(ipa: File, vararg extra: String): Result {
        val bom = tmp.root.resolve("declared-bom.json").apply { writeText("""{"bomFormat":"CycloneDX"}""") }
        return cli("declare", "--platform", "ios", "--scope", "ebees/ecommerce/hml", "--artifact", ipa.path, "--sbom", bom.path,
            "--profile-id", "ios_lab", *extra)
    }

    private fun json(text: String): JsonObject = JsonParser.parseString(text).asJsonObject
    private fun properties(o: JsonObject) = o.getAsJsonArray("properties").map { it.asJsonObject.get("name").asString to it.asJsonObject.get("value").asString }
    private fun provenance() = json(json(String(seen.first { it.first.endsWith("/shield/builds") }.second)).get("provenanceJson").asString)

    // ---- sbom

    @Test fun theSbomListsWhatIsEmbeddedAndSaysWhatItCannotSee() {
        val file = ipa(signed + embedded)
        val before = file.readBytes()
        val (r, out) = sbom(file)
        assertEquals(r.err, 0, r.exit)
        assertArrayEquals(before, file.readBytes())
        val bom = json(out.readText())
        val components = bom.getAsJsonArray("components").map { it.asJsonObject }
        assertEquals(listOf("Frameworks/Alamofire.framework", "Frameworks/NoPlist.framework", "Frameworks/libswiftCore.dylib",
            "PlugIns/Share.appex", "PlugIns/Share.appex/Frameworks/Inner.framework"), components.map { it.get("bom-ref").asString })
        assertEquals("5.9.1", components[0].get("version").asString)
        // Never a guessed version or origin.
        for (i in listOf(1, 2, 4)) { assertNull(components[i].get("version")); assertTrue("sentomaru:version" to "not in the package" in properties(components[i])) }
        assertTrue(components.none { it.has("purl") })
        assertEquals("application", components[3].get("type").asString)
        // The document itself says it is partial.
        assertEquals("incomplete", bom.getAsJsonArray("compositions")[0].asJsonObject.get("aggregate").asString)
        val meta = properties(bom.getAsJsonObject("metadata"))
        assertTrue("sentomaru:complete" to "false" in meta)
        assertTrue("sentomaru:artifact-sha256" to Declare.sha256(before) in meta)
        assertTrue(meta.any { it.first == "sentomaru:not-visible" && "statically linked" in it.second })
        assertTrue(r.err, "sbom-notice: partial" in r.err)
        val summary = json(r.out)
        assertFalse(summary.get("complete").asBoolean)
        assertEquals(5, summary.get("components").asInt); assertEquals(3, summary.get("withoutVersion").asInt)
        assertTrue(seen.isEmpty())
    }

    @Test fun theEntryOrderDoesNotChangeTheComponents() {
        fun list(entries: Map<String, String>) = sbom(ipa(entries)).let { (r, f) -> assertEquals(r.err, 0, r.exit); json(f.readText()).get("components") }
        val all = signed + embedded
        assertEquals(list(all), list(all.entries.reversed().associate { it.toPair() }))
    }

    @Test fun anAppWithNoEmbeddedLibraryIsRefusedInsteadOfAnEmptyList() {
        val (r, out) = sbom(ipa(signed + ("${root}PlugIns/Share.appex/Info.plist" to plist("a.b", "1", "1"))))
        assertEquals(3, r.exit)
        assertTrue(r.err, "input-format" in r.err && "Podfile.lock" in r.err)
        assertFalse(out.exists())
    }

    @Test fun sbomUsage() {
        val file = ipa(signed + embedded)
        val out = tmp.root.resolve("u.json").path
        for (args in listOf(listOf("--platform", "ios", "--out", out), listOf("--ipa", file.path, "--out", out),
            listOf("--platform", "ios", "--ipa", file.path), listOf("--platform", "ios", "--ipa", file.path, "--out", out, "--project", "."),
            listOf("--platform", "ios", "--ipa", file.path, "--out", out, "--apk", file.path),
            listOf("--platform", "ios", "--ipa", tmp.root.path, "--out", out), listOf("--platform", "ios", "--ipa", file.path, "--out", file.path)))
            assertEquals("$args", 2, cli("sbom", *args.toTypedArray()).exit)
        assertEquals(0, sbom(file).first.exit)   // the input is still whole after the refused --out
    }

    // ---- hostile packages, through both commands

    private fun refused(file: File, word: String) {
        val (r, out) = sbom(file)
        assertEquals("$word: ${r.err}", 3, r.exit); assertTrue(r.err, word in r.err); assertFalse(out.exists())
        val d = declare(file, "--signing-cert-sha256", cert)
        assertEquals("$word: ${d.err}", 3, d.exit); assertTrue(d.err, word in d.err)
        assertTrue(seen.isEmpty())
    }

    /** Rewrites bytes of [file]: the external attributes of the central record of [entry] (type nibble [type]). */
    private fun withType(file: File, entry: String, type: Int) = file.apply {
        val b = readBytes(); val name = entry.toByteArray()
        val at = (0 until b.size - 46 - name.size).last { i -> b[i] == 0x50.toByte() && b[i + 1] == 0x4b.toByte() && b[i + 2] == 1.toByte() &&
            b[i + 3] == 2.toByte() && name.indices.all { b[i + 46 + it] == name[it] } }
        b[at + 41] = (type shl 4).toByte()
        writeBytes(b)
    }

    @Test fun linksSpecialFilesAndUnsafeNamesAreRefused() {
        val lib = "${root}Frameworks/libswiftCore.dylib"
        refused(withType(ipa(signed + embedded), lib, 0xA), "symbolic link inside the IPA")
        refused(withType(ipa(signed + embedded), lib, 0x1), "special file inside the IPA")
        for (bad in listOf("../evil.dylib", "/etc/evil", "${root}../../evil", "Payload\\evil", "C:evil"))
            refused(ipa(signed + embedded + (bad to "x")), "unsafe entry name")
        assertEquals(0, sbom(withType(ipa(signed + embedded), lib, 0x8)).first.exit)   // a regular file with its Unix type set
    }

    @Test fun duplicateNamesAreRefused() {
        val file = ipa(signed + embedded + ("${root}Frameworks/libA.dylib" to "x") + ("${root}Frameworks/libB.dylib" to "y"))
        file.writeBytes(String(file.readBytes(), Charsets.ISO_8859_1).replace("libB.dylib", "libA.dylib").toByteArray(Charsets.ISO_8859_1))
        refused(file, "duplicate entry name")
        refused(ipa(signed + embedded + ("${root}x" to "x") + ("${root}x/" to "")), "duplicate entry name")
    }

    @Test fun namesThatDifferOnlyInCaseAreTheSameName() {
        refused(ipa(signed + embedded + ("${root}Frameworks/LIBSWIFTCORE.dylib" to "x")), "duplicate entry name")
        // Different files in what is one folder on a Mac.
        refused(ipa(signed + embedded + ("${root}Frameworks/alamofire.framework/Other" to "x")), "duplicate component name")
    }

    @Test fun zip64IsRefused() {
        fun patched(change: (ByteArray) -> Unit) = ipa(signed + embedded).apply { writeBytes(readBytes().also(change)) }
        // The end record (22 bytes, no comment): 0xFFFF entries, or an offset of 0xFFFFFFFF, sends the reader to the zip64 record.
        refused(patched { b -> for (i in b.size - 14 until b.size - 10) b[i] = -1 }, "zip64")
        refused(patched { b -> for (i in b.size - 6 until b.size - 2) b[i] = -1 }, "zip64")
        // One entry with its size in the zip64 extra field.
        refused(patched { b ->
            val central = java.nio.ByteBuffer.wrap(b).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt(b.size - 6)
            for (i in central + 24 until central + 28) b[i] = -1
        }, "zip64")
    }

    @Test fun oversizeNestedPlistsTooManyComponentsAndBrokenFilesAreRefused() {
        refused(ipa(signed + ("${root}Frameworks/Big.framework/Info.plist" to " ".repeat(1024 * 1024 + 1))), "nested Info.plist above 1 MiB")
        refused(ipa(signed + (0..Sbom.MAX_COMPONENTS).associate { "${root}Frameworks/l$it.dylib" to "" }), "input-too-large")
        refused(ipa(signed + ("${root}Frameworks/Odd.framework/Info.plist" to "<plist><dict><key>A</key></dict></plist>")), "input-format")
        refused(ipa(signed + ("${root}Frameworks/a\nb.dylib" to "x")), "control characters")
        refused(tmp.newFile("text.ipa").apply { writeText("not a zip") }, "input-format")
        refused(ipa(mapOf("AndroidManifest.xml" to "x")), "input-format")
        val whole = ipa(signed + embedded)
        refused(tmp.newFile("cut.ipa").apply { writeBytes(whole.readBytes().copyOf(whole.length().toInt() / 2)) }, "input-format")
    }

    @Test fun aFileAboveTheLimitIsRefusedBeforeItIsRead() {
        val big = tmp.newFile("big.ipa")
        java.io.RandomAccessFile(big, "rw").use { it.setLength(ArtifactReader.MAX_BYTES + 1) }   // sparse: takes no disk
        refused(big, "input-too-large")
    }

    /** 20 arrays, each naming the next one 200 times: under 5 KB of file, 200^20 objects if expanded. */
    @Test fun aBinaryPlistThatExpandsWithoutBoundIsRefused() {
        val body = java.io.ByteArrayOutputStream().apply { write("bplist00".toByteArray()) }
        val offsets = ArrayList<Int>()
        for (level in 0 until 20) { offsets += body.size(); body.write(byteArrayOf(0xAF.toByte(), 0x10, 200.toByte())); repeat(200) { body.write(level + 1) } }
        offsets += body.size(); body.write(0x09)
        val table = body.size()
        offsets.forEach { body.write(it shr 8); body.write(it) }
        body.write(ByteArray(32).also { it[6] = 2; it[7] = 1; it[15] = offsets.size.toByte(); it[30] = (table shr 8).toByte(); it[31] = table.toByte() })
        val e = org.junit.Assert.assertThrows(ProtectException::class.java) { IpaReader.parsePlist(body.toByteArray().inputStream()) }
        assertEquals("binary plist expands too much", e.detail)
    }

    // ---- declare

    @Test fun declareSendsTheBuildThenTheSbomAndClaimsNoProtection() {
        val file = ipa(signed + embedded)
        val before = file.readBytes()
        val r = declare(file, "--signing-cert-sha256", cert.uppercase().chunked(2).joinToString(":"))
        assertEquals(r.err, 0, r.exit)
        assertArrayEquals(before, file.readBytes())
        assertEquals(listOf("/v1/ebees/ecommerce/hml/shield/builds", "/v1/ebees/ecommerce/hml/shield/sboms"), seen.map { it.first })
        val body = json(String(seen[0].second))
        assertEquals("1.2.3 (45)", body.get("buildVersion").asString)
        assertEquals(Declare.sha256(before), body.get("artifactDigest").asString)
        assertEquals(cert, body.get("signingCertDigest").asString)
        assertEquals(Declare.sha256(seen[1].second), body.get("sbomDigest").asString)
        assertFalse(body.has("versionCode"))
        val p = provenance()
        assertEquals(listOf("ios", "ipa", "declared-by-ci"), listOf("platform", "artifactKind", "signer").map { p.get(it).asString })
        assertFalse(p.get("codeSignatureVerified").asBoolean)
        val absent = """{"sentomaruSdkFramework":"absent","networkPinning":"absent","sealedAssets":"absent"}"""
        assertEquals(json(absent), p.getAsJsonObject("protections"))
        assertEquals(json(absent), json(r.out).getAsJsonObject("protections"))
        assertTrue(p.getAsJsonArray("notVerified").any { "active in the app" in it.asString })
    }

    @Test fun aProtectionIsReportedOnlyAsPresentInThePackage() {
        val pinned = plist("br.com.example.ios", "1.2.3", "45", "<key>NSAppTransportSecurity</key><dict><key>NSPinnedDomains</key>" +
            "<dict><key>api.example.com</key><dict/></dict></dict>")
        val r = declare(ipa(signed + embedded + ("${root}Info.plist" to pinned) + ("${root}assets/sentomaru/sealed/header.bin" to "x") +
            ("${root}Frameworks/SentomaruCore.framework/SentomaruCore" to "x")), "--signing-cert-sha256", cert)
        assertEquals(r.err, 0, r.exit)
        assertEquals(setOf("present-in-package"), provenance().getAsJsonObject("protections").entrySet().map { it.value.asString }.toSet())
    }

    @Test fun anUnsignedIpaIsRefusedAndNothingIsSent() {
        val r = declare(ipa(signed - "${root}_CodeSignature/CodeResources" + embedded), "--signing-cert-sha256", cert)
        assertEquals(3, r.exit); assertTrue(r.err, "input-signature" in r.err)
        assertTrue(seen.isEmpty())
    }

    @Test fun aVersionThatIsNotPlainNeedsBuildVersion() {
        val file = ipa(signed + embedded + ("${root}Info.plist" to plist("br.com.example.ios", "1.2 beta", "45")))
        val r = declare(file, "--signing-cert-sha256", cert)
        assertEquals(2, r.exit); assertTrue(r.err, "--build-version" in r.err)
        assertEquals(0, declare(file, "--signing-cert-sha256", cert, "--build-version", "1.2 beta (45)").exit)
    }

    @Test fun declareUsage() {
        val file = ipa(signed + embedded)
        val missing = declare(file)
        assertEquals(2, missing.exit); assertTrue(missing.err, "--signing-cert-sha256 is required" in missing.err)
        for (extra in listOf(listOf("--version-code", "45"), listOf("--play-signing-cert-sha256", cert), listOf("--protect-report", "r.json"),
            listOf("--source", "web"), listOf("--out", file.path)))
            assertEquals("$extra", 2, declare(file, "--signing-cert-sha256", cert, *extra.toTypedArray()).exit)
        assertEquals(2, declare(file, "--signing-cert-sha256", "zz").exit)
        // The certificate option never replaces the one read from an Android artifact.
        val android = cli("declare", "--scope", "ebees/ecommerce/hml", "--artifact", file.path, "--sbom", file.path, "--profile-id", "abc",
            "--signing-cert-sha256", cert)
        assertEquals(2, android.exit); assertTrue(android.err, "goes with --platform ios" in android.err)
        assertTrue(seen.isEmpty())
        assertEquals(0, declare(file, "--signing-cert-sha256", cert).exit)
    }
}
