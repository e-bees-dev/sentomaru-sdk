package br.com.ebees.sentomaru.protect

import com.android.aapt.Resources
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.time.LocalDate
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * `device-signals` (CLI side, 20/11/2026), on bundles built at test time: the control writes exactly one meta-data in the init provider
 * with the named D-05 signals, in catalog order, and nothing else changes. It is in Controls.all (build 0.6.4, out of the laboratory) and collects nothing.
 * (Fixture copied from `UiShieldTest`: G-10 `ui-shield` (UIS-02, the CLI side): on bundles built at test time (aapt2 link, d8, bundletool build-bundle), the control
 * plans and applies manifest changes only, refuses an activity the manifest does not declare, writes exactly the
 * meta-data the runtime reads (`UiShield.java`) and declares `HIDE_OVERLAY_WINDOWS` only when asked and missing. UIS-01
 * (what the runtime does per screen) is `UiShieldPolicyTest` in :protect-runtime. The control is behind the laboratory gate.
 */
class DeviceSignalsTest {
    companion object {
        private lateinit var work: File
        private lateinit var plain: File        // activities .Main, pay.PayActivity (relative to the package) and an alias
        private lateinit var overlayDeclared: File
        private const val URL = "https://api.example/v1/ebees/exampleapp/hml/installations"
        private const val PKG = "br.com.example.fixture"

        private fun exec(vararg cmd: String): String {
            val p = ProcessBuilder(*cmd).redirectErrorStream(true).start()
            val log = p.inputStream.bufferedReader().readText()
            check(p.waitFor() == 0) { "${cmd.take(4)} failed: $log" }
            return log
        }

        private fun jdk(tool: String) = File(System.getProperty("java.home"), "bin/$tool").path

        private fun zip(target: File, entries: List<Pair<String, ByteArray>>) {
            ZipOutputStream(target.outputStream()).use { z -> for ((n, b) in entries) { z.putNextEntry(ZipEntry(n)); z.write(b); z.closeEntry() } }
        }

        @BeforeClass @JvmStatic fun fixtures() {
            work = Files.createTempDirectory("protect-devsig").toFile()
            val home = File(System.getProperty("android.home").ifEmpty { System.getenv("ANDROID_HOME") ?: "" })
            val buildTools = home.resolve("build-tools").listFiles()!!.filter { it.resolve("lib/d8.jar").isFile && it.resolve("aapt2").isFile }.maxByOrNull { it.name }!!
            val androidJar = home.resolve("platforms").listFiles()!!.filter { it.resolve("android.jar").isFile }
                .maxByOrNull { it.name.removePrefix("android-").toIntOrNull() ?: 0 }!!.resolve("android.jar")
            val src = work.resolve("src/br/com/example/fixture").apply { mkdirs() }.resolve("App.java")
            src.writeText("package $PKG; public class App extends android.app.Application {}")
            val classes = work.resolve("classes").apply { mkdirs() }
            exec(jdk("javac"), "--release", "11", "-cp", androidJar.path, "-d", classes.path, src.path)
            val dexOut = work.resolve("dex").apply { mkdirs() }
            exec(jdk("java"), "-cp", buildTools.resolve("lib/d8.jar").path, "com.android.tools.r8.D8", "--min-api", "28", "--lib", androidJar.path,
                "--output", dexOut.path, classes.resolve("br/com/example/fixture/App.class").path)
            fun bundle(name: String, extraPermission: String): File {
                val manifest = work.resolve("$name.xml").apply { writeText("""
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$PKG" android:versionCode="42">
                      <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="35"/>
                      <uses-permission android:name="android.permission.INTERNET"/>
                      $extraPermission
                      <application android:label="fixture" android:name="$PKG.App">
                        <activity android:name=".Main" android:exported="true"/>
                        <activity android:name="$PKG.pay.PayActivity"/>
                        <activity-alias android:name="Alias" android:targetActivity=".Main"/>
                      </application>
                    </manifest>""".trimIndent()) }
                val linked = work.resolve("$name-linked.zip")
                exec(buildTools.resolve("aapt2").path, "link", "-o", linked.path, "-I", androidJar.path, "--manifest", manifest.path, "--proto-format")
                val module = ZipFile(linked).use { z -> z.entries().toList().filter { !it.isDirectory }.map { e ->
                    (if (e.name == "AndroidManifest.xml") "manifest/AndroidManifest.xml" else e.name) to z.getInputStream(e).readBytes() } } +
                    ("dex/classes.dex" to dexOut.resolve("classes.dex").readBytes())
                val base = work.resolve("$name-base.zip").also { zip(it, module) }
                return work.resolve("$name.aab").also { AabInjectionTest.bundletool("build-bundle", "--modules=${base.path}", "--output=${it.path}") }
            }
            plain = bundle("plain", "")
            overlayDeclared = bundle("overlay", "")
        }
    }

    private val runtime = """"runtime-injection":{"version":"1","enrollmentUrl":"$URL"}"""
    private fun signals(detectors: String = """["root_artifacts","app_debuggable"]""") =
        """"device-signals":{"version":"1","detectors":$detectors}"""

    private fun profile(controls: String) = work.resolve("profile-${controls.hashCode()}.json").apply {
        writeText("""{"schemaVersion":"1","kind":"protect","profileId":"fixture-protect","scope":{"organization":"ebees","app":"exampleapp","environment":"hml"},"controls":{$controls}}""")
    }

    private fun run(vararg args: String, env: Map<String, String> = mapOf("SENTOMARU_LAB" to "1")): Triple<Int, String, String> {
        val out = StringBuilder(); val err = StringBuilder()
        val code = Cli.run(args.toList(), env, { out.append(it) }, { err.append(it) })
        return Triple(code, out.toString(), err.toString())
    }

    private fun lab(input: File, out: File, controls: String, vararg extra: String) =
        run("--input", input.path, "--profile", profile(controls).path, "--out", out.path, "--lab-unregistered", *extra)

    private fun report(out: File): JsonObject = JsonParser.parseString(out.resolve("report.json").readText()).asJsonObject

    private fun manifestOf(aab: File): Resources.XmlNode = ZipFile(aab).use { z ->
        Resources.XmlNode.parseFrom(z.getInputStream(z.getEntry("base/manifest/AndroidManifest.xml")).readBytes()) }

    private fun metaData(node: Resources.XmlNode): Map<String, String> {
        val application = node.element.childList.first { it.hasElement() && it.element.name == "application" }.element
        val provider = application.childList.first { it.hasElement() && it.element.name == "provider" }.element
        return provider.childList.filter { it.hasElement() && it.element.name == "meta-data" }.associate { c ->
            c.element.attributeList.first { it.name == "name" }.value to c.element.attributeList.first { it.name == "value" }.value }
    }

    @Test fun theControlIsListedAndAvailableWithoutTheLaboratoryGate() {
        assertTrue(Controls.all.contains(DeviceSignalsControl) && !Controls.laboratory.contains(DeviceSignalsControl))
        assertTrue(Controls.byId("device-signals") === DeviceSignalsControl)
        assertTrue(Controls.laboratory.isEmpty())
        val ids = JsonParser.parseString(run("controls", "--json").second).asJsonArray.map { it.asJsonObject.get("id").asString }
        assertEquals(listOf("runtime-injection", "network-signing", "build-obfuscation", "asset-encryption", "network-pinning", "ui-shield", "device-signals"), ids)
        val profile = Profile.parse(profile("$runtime, ${signals()}").readBytes())
        assertEquals(listOf("runtime-injection", "device-signals"), Controls.resolve(profile, ControlContext(LocalDate.of(2026, 11, 23), lab = false)).map { it.first.id })
    }

    @Test fun withoutTheGateTheSectionIsPlannedAndARegisteredRunStillRefusesTheGateVariable() {
        val r = run("--input", plain.path, "--profile", profile("$runtime, ${signals()}").path, "--out", work.resolve("out-nogate").path, "--dry-run", "--sign", "none", env = emptyMap())
        assertEquals(r.third, 0, r.first)
        // D-16-lab-gate stays for every laboratory behaviour: a registered run refuses SENTOMARU_LAB=1 whatever the profile.
        val gate = run("--input", plain.path, "--profile", profile("$runtime, ${signals()}").path, "--out", work.resolve("out-gate").path, "--sign", "none", env = mapOf("SENTOMARU_LAB" to "1"))
        assertEquals(gate.third, 2, gate.first)
        assertTrue(gate.third, gate.third.contains("lab-gate-registered"))
    }

    @Test fun theDryRunPlansOneMetaDataAndWarnsThatTheRuntimeCollectsNothing() {
        val (code, out, err) = run("--input", plain.path, "--profile", profile("$runtime, ${signals()}").path, "--out", work.resolve("out-dry").path, "--dry-run", "--sign", "none")
        assertEquals(err, 0, code)
        val report = JsonParser.parseString(out).asJsonObject
        val control = report.getAsJsonArray("controls").first { it.asJsonObject.get("id").asString == "device-signals" }.asJsonObject
        assertEquals("planned", control.get("status").asString)
        assertEquals(listOf("manifest.meta-data.added:device-signals"),
            control.getAsJsonArray("changes").map { it.asJsonObject.let { c -> c.get("id").asString + ":" + c.get("target").asString } })
        assertEquals(listOf("2", "sdk-collector"), listOf("detectors", "applies").map { control.getAsJsonObject("evidence").get(it).asString })
        assertTrue(report.getAsJsonArray("warnings").any { it.asJsonObject.get("code").asString == "device-signals-needs-sdk" })
    }

    @Test fun appliesOneMetaDataInCatalogOrderAndChangesNothingElse() {
        val out = work.resolve("out-apply")
        val (code, _, err) = lab(plain, out, "$runtime, ${signals()}")
        assertEquals(err, 0, code)
        val protected = out.resolve("plain.lab.aab")
        AabInjectionTest.bundletool("validate", "--bundle=${protected.path}")
        assertEquals(mapOf(AabInjector.ENROLLMENT_URL_KEY to URL, DeviceSignalsControl.KEY to "app_debuggable,root_artifacts"), metaData(manifestOf(protected)))
        val applied = report(out).getAsJsonArray("controls").first { it.asJsonObject.get("id").asString == "device-signals" }.asJsonObject
        assertEquals("applied", applied.get("status").asString)
        val before = ZipFile(plain).use { z -> z.entries().toList().associate { it.name to z.getInputStream(it).readBytes().toList() } }
        val after = ZipFile(protected).use { z -> z.entries().toList().associate { it.name to z.getInputStream(it).readBytes().toList() } }
        assertEquals(before.keys + "base/dex/classes2.dex", after.keys)
        for ((name, bytes) in before) if (name != "base/manifest/AndroidManifest.xml") assertEquals(name, bytes, after[name])
        // With ui-shield in the same profile, both meta-data sets are there.
        val both = work.resolve("out-both")
        assertEquals(0, lab(plain, both, "$runtime, ${signals("""["emulator_indicated"]""")}, " +
            """"ui-shield":{"version":"1","mode":"all_activities","activities":[],"hideOverlayWindows":false}""").first)
        val meta = metaData(manifestOf(both.resolve("plain.lab.aab")))
        assertEquals("emulator_indicated", meta[DeviceSignalsControl.KEY]); assertEquals("all_activities", meta[UiShieldControl.MODE_KEY])
    }

    @Test fun refusalsAreStableAndLeaveNoArtifact() {
        fun code(result: Triple<Int, String, String>) = JsonParser.parseString(result.third).asJsonObject.get("code").asString
        val alone = lab(plain, work.resolve("out-alone"), signals())
        assertEquals(alone.third, 4, alone.first); assertEquals("control-prerequisite", code(alone))
        for ((name, section) in mapOf(
            "empty" to signals("[]"), "unknown id" to signals("""["root_artifacts","frida"]"""), "repeated" to signals("""["root_artifacts","root_artifacts"]"""),
            "not text" to signals("[1]"), "not an array" to signals("\"root_artifacts\""),
            "unknown field" to """"device-signals":{"version":"1","detectors":["root_artifacts"],"extra":1}""",
            "missing field" to """"device-signals":{"version":"1"}""")) {
            val r = lab(plain, work.resolve("out-bad-${name.hashCode()}"), "$runtime, $section")
            assertEquals("$name: ${r.third}", 4, r.first); assertEquals(name, "profile-format", code(r))
            assertFalse(work.resolve("out-bad-${name.hashCode()}").list().orEmpty().any { it.endsWith(".aab") })
        }
        val first = work.resolve("out-first").also { assertEquals(0, lab(plain, it, "$runtime, ${signals()}").first) }
        val twice = lab(first.resolve("plain.lab.aab"), work.resolve("out-twice"), "$runtime, ${signals()}")
        assertEquals(twice.third, 5, twice.first)
    }

    @Test fun theDetectorsAreTheCatalogRaspCapabilities() {
        val catalog = File(System.getProperty("sentomaru.signalsCatalog") ?: "../../contracts/sdk/signals-catalog-v1.json")
        if (catalog.isFile) {
            val text = catalog.readText()
            for (id in DeviceSignalsControl.DETECTORS) assertTrue(id, text.contains("\"$id\""))
        }
        assertEquals(6, DeviceSignalsControl.DETECTORS.size)
    }
}
