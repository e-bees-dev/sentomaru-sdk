package br.com.ebees.sentomaru.protect

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * G21: `sentomaru sbom --apk` builds a partial CycloneDX SBOM from the version markers a finished APK or AAB keeps
 * (META-INF/<group>_<artifact>.version), says it is partial, and refuses a package with no marker. Synthetic packages
 * written here; no Gradle and no process.
 */
class SbomApkTest {
    @get:Rule val tmp = TemporaryFolder()

    private class Result(val exit: Int, val out: String, val err: String)

    private fun run(vararg args: String): Result {
        val out = StringBuilder(); val err = StringBuilder()
        val exit = Sbom.run(args.toList(), { out.appendLine(it) }, { err.appendLine(it) })
        return Result(exit, out.toString(), err.toString())
    }

    private fun zip(name: String, entries: Map<String, String>): File {
        val file = tmp.root.resolve(name)
        ZipOutputStream(file.outputStream()).use { z ->
            for ((path, text) in entries) { z.putNextEntry(ZipEntry(path)); z.write(text.toByteArray()); z.closeEntry() }
        }
        return file
    }

    private val markers = mapOf(
        "AndroidManifest.xml" to "binary-manifest-fixture",
        "classes.dex" to "dex-fixture",
        "META-INF/androidx.core_core.version" to "1.13.1\n",
        "META-INF/com.google.android.material_material.version" to "1.12.0",
        "META-INF/androidx.lifecycle_lifecycle-runtime.version" to "2.8.7\r\n",
        "META-INF/kotlinx_coroutines_core.version" to "1.7.3",          // no dotted group: not recoverable, skipped
        "META-INF/androidx.fixture_garbage.version" to "not a version!", // content is not one version token, skipped
        "META-INF/sub/androidx.nested_nested.version" to "1.0.0",       // not directly under META-INF, ignored
        "res/raw/androidx.fake_fake.version" to "9.9.9",               // not under META-INF, ignored
    )

    @Test fun anApkGivesThePartialSbomOfItsVersionMarkersAndSaysSo() {
        val out = tmp.root.resolve("out/bom.json")
        val r = run("--apk", zip("app-release.apk", markers).path, "--out", out.path)
        assertEquals(r.err, 0, r.exit)
        assertTrue(r.err, r.err.startsWith("sbom-notice: partial: ") && "--project" in r.err)
        val sbom = JsonParser.parseString(out.readText()).asJsonObject
        assertEquals("CycloneDX", sbom.get("bomFormat").asString)
        assertEquals("1.6", sbom.get("specVersion").asString)
        assertEquals("incomplete", sbom.getAsJsonArray("compositions")[0].asJsonObject.get("aggregate").asString)
        val property = sbom.getAsJsonObject("metadata").getAsJsonArray("properties")[0].asJsonObject
        assertEquals("sentomaru:sbom-source" to Sbom.APK_SOURCE, property.get("name").asString to property.get("value").asString)
        val components = sbom.getAsJsonArray("components").map { it.asJsonObject }
        assertEquals(listOf("pkg:maven/androidx.core/core@1.13.1", "pkg:maven/androidx.lifecycle/lifecycle-runtime@2.8.7",
            "pkg:maven/com.google.android.material/material@1.12.0"), components.map { it.get("purl").asString })
        assertEquals(listOf("androidx.lifecycle", "lifecycle-runtime", "2.8.7"),
            listOf("group", "name", "version").map { components[1].get(it).asString })
        val summary = JsonParser.parseString(r.out).asJsonObject
        assertEquals(3, summary.get("components").asInt)
        assertEquals(2, summary.get("skippedMarkers").asInt)
        assertFalse(summary.get("complete").asBoolean)
        assertEquals(Declare.sha256(out.readBytes()), summary.get("sha256").asString)
    }

    @Test fun anAabIsReadThroughItsBaseRoot() {
        val aab = zip("app-release.aab", mapOf("base/dex/classes.dex" to "dex", "base/root/META-INF/androidx.core_core.version" to "1.13.1"))
        val out = tmp.root.resolve("aab.json")
        val r = run("--apk", aab.path, "--out", out.path)
        assertEquals(r.err, 0, r.exit)
        assertEquals("pkg:maven/androidx.core/core@1.13.1",
            JsonParser.parseString(out.readText()).asJsonObject.getAsJsonArray("components")[0].asJsonObject.get("purl").asString)
    }

    @Test fun thePackageOrderDoesNotChangeTheBytes() {
        val a = tmp.root.resolve("a.json"); val b = tmp.root.resolve("b.json")
        assertEquals(0, run("--apk", zip("a.apk", markers).path, "--out", a.path).exit)
        assertEquals(0, run("--apk", zip("b.apk", markers.entries.reversed().associate { it.toPair() }).path, "--out", b.path).exit)
        assertEquals(a.readText(), b.readText())
    }

    @Test fun aPackageWithoutMarkersIsRefusedWithTheReasonAndNoFile() {
        val out = tmp.root.resolve("none.json")
        val r = run("--apk", zip("stripped.apk", mapOf("classes.dex" to "dex", "META-INF/kotlinx_coroutines_core.version" to "1.7.3")).path,
            "--out", out.path)
        assertEquals(3, r.exit)
        assertTrue(r.err, "input-format" in r.err && "META-INF/*.version" in r.err && "sentomaru sbom --project" in r.err)
        assertFalse(out.exists())
    }

    @Test fun refusals() {
        val apk = zip("app.apk", markers)
        assertEquals(3, run("--apk", tmp.newFile("plain.apk").apply { writeText("not a zip") }.path, "--out", "x.json").exit)
        assertEquals(2, run("--apk", tmp.root.resolve("missing.apk").path, "--out", "x.json").exit)
        assertEquals(2, run("--apk", apk.path).exit)
        val mixed = run("--apk", apk.path, "--out", "x.json", "--project", tmp.root.path)
        assertEquals(2, mixed.exit); assertTrue(mixed.err, "--apk takes only --out" in mixed.err)
        assertEquals(2, run("--apk", apk.path, "--out", "x.json", "--gradle-bom", "g.json").exit)
        assertEquals(2, run("--out", "x.json").exit)   // neither --project nor --apk
    }
}
