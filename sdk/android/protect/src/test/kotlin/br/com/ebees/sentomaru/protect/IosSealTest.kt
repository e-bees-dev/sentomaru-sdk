package br.com.ebees.sentomaru.protect

import br.com.ebees.sentomaru.sdk.sealed.SealedReader
import br.com.ebees.sentomaru.sdk.sealed.SealedSource
import br.com.ebees.sentomaru.sdk.sealed.SentomaruSealedException
import com.google.gson.JsonParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * #753: `sentomaru seal-ios`. What it writes is read back with the D-14b reader itself (the Android reader, the same format
 * the Swift reader checks against the shared vectors), bound to the bundle's `CFBundleIdentifier` and integer
 * `CFBundleVersion`; the refusals are the ones the command documents.
 */
class IosSealTest {
    private val work: File = Files.createTempDirectory("ios-seal").toFile()

    private fun plist(id: String, version: String, binary: Boolean = false): String =
        """<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>$id</string>""" +
            """<key>CFBundleVersion</key><string>$version</string><key>CFBundleShortVersionString</key><string>1.0</string></dict></plist>"""

    private fun bundle(id: String = "br.com.ebees.lab.sealed", version: String = "42"): File =
        File(work, "Lab.app").apply { mkdirs(); File(this, "Info.plist").writeText(plist(id, version)) }

    private fun source(): File = File(work, "src").apply {
        File(this, "dados").mkdirs()
        File(this, "dados/catalogo.json").writeText("""{"itens":[1,2,3]}""")
        File(this, "textos.json").writeText("""{"saudacao":"olá","fim":"tchau"}""")
    }

    private class Dir(private val root: File) : SealedSource {
        override fun read(path: String, limit: Int): ByteArray? = File(root, path).takeIf { it.isFile }?.readBytes()?.let { it.copyOf(minOf(it.size, limit + 1)) }
        override fun readAll(path: String): ByteArray = File(root, path).takeIf { it.isFile }?.readBytes() ?: throw java.io.FileNotFoundException(path)
    }

    private fun run(vararg args: String): Triple<Int, String, String> {
        val out = StringBuilder()
        val err = StringBuilder()
        val code = Cli.run(listOf("seal-ios", *args), emptyMap(), { out.appendLine(it) }, { err.appendLine(it) })
        return Triple(code, out.toString(), err.toString())
    }

    @Test fun sealsNativeBundleAndTheReaderOpensItWithTheBundleBinding() {
        val app = bundle()
        val src = source()
        val (code, out, err) = run("--bundle", app.path, "--source", src.path, "--assets", "assets/dados/catalogo.json",
            "--strings", "assets/textos.json", "--json")
        assertEquals(err, 0, code)
        val report = JsonParser.parseString(out).asJsonObject
        assertEquals(IosSeal.IOS_BINDING, report.get("binding").asString)
        assertEquals("br.com.ebees.lab.sealed", report.get("bundleId").asString)
        assertEquals(42L, report.get("versionCode").asLong)
        assertEquals(2, report.get("files").asInt) // the asset and the strings file
        val reader = SealedReader(Dir(app), "br.com.ebees.lab.sealed", 42)
        assertArrayEquals("""{"itens":[1,2,3]}""".toByteArray(), reader.bytes("assets/dados/catalogo.json"))
        assertEquals("olá", reader.string("saudacao"))
        // No plaintext reached the bundle.
        val sealed = File(app, AssetEncryption.SEALED_DIR).listFiles()!!.map { it.name }.sorted()
        assertEquals(3, sealed.size)
        assertTrue("header.bin" in sealed)
        assertFalse(File(app, "assets/dados/catalogo.json").exists())
        for (f in File(app, AssetEncryption.SEALED_DIR).listFiles()!!) assertFalse(String(f.readBytes(), Charsets.ISO_8859_1).contains("itens"))
    }

    @Test fun aDifferentBundleVersionOrIdDoesNotOpen() {
        val app = bundle()
        assertEquals(0, run("--bundle", app.path, "--source", source().path, "--assets", "assets/dados/catalogo.json").first)
        for ((id, v) in listOf("br.com.ebees.lab.sealed" to 43L, "br.com.ebees.lab.outro" to 42L)) {
            try {
                SealedReader(Dir(app), id, v).bytes("assets/dados/catalogo.json")
                fail("opened with $id $v")
            } catch (e: SentomaruSealedException) {
                assertEquals(SentomaruSealedException.Code.INTEGRITY, e.code)
            }
        }
    }

    @Test fun flutterKeysAreCanonicalUnderFlutterAssets() {
        val app = bundle()
        val src = File(work, "proj").apply { File(this, "assets/dados").mkdirs(); File(this, "assets/dados/x.bin").writeBytes(byteArrayOf(1, 2, 3)) }
        assertEquals(0, run("--bundle", app.path, "--source", src.path, "--assets", "assets/dados/x.bin", "--flutter").first)
        assertArrayEquals(byteArrayOf(1, 2, 3), SealedReader(Dir(app), "br.com.ebees.lab.sealed", 42).bytes("assets/flutter_assets/assets/dados/x.bin"))
    }

    @Test fun aPlainCopyInTheBundleIsRefused() {
        val app = bundle()
        File(app, "Frameworks/App.framework/flutter_assets/assets/dados").mkdirs()
        File(app, "Frameworks/App.framework/flutter_assets/assets/dados/x.bin").writeBytes(byteArrayOf(9))
        val src = File(work, "proj").apply { File(this, "assets/dados").mkdirs(); File(this, "assets/dados/x.bin").writeBytes(byteArrayOf(1)) }
        val (code, _, err) = run("--bundle", app.path, "--source", src.path, "--assets", "assets/dados/x.bin", "--flutter")
        assertEquals(5, code)
        assertTrue(err, err.startsWith("app-incompatible: ${IosSeal.ORIGINAL_IN_BUNDLE}"))
        assertFalse(File(app, AssetEncryption.SEALED_DIR).exists())
    }

    @Test fun aDottedBundleVersionIsRefusedNeverRewritten() {
        for (v in listOf("1.2.3", "", "-1", "1234567890123456789")) {
            val app = bundle(version = v)
            val (code, _, err) = run("--bundle", app.path, "--source", source().path, "--assets", "assets/dados/catalogo.json")
            assertEquals(v, 5, code)
            assertTrue(err, err.startsWith("app-incompatible: ${IosSeal.BUNDLE_VERSION_NOT_INTEGER}"))
        }
    }

    @Test fun aMissingAssetOrBadPathIsRefused() {
        val app = bundle()
        assertEquals(5, run("--bundle", app.path, "--source", source().path, "--assets", "assets/nao/existe.json").first)
        assertEquals(4, run("--bundle", app.path, "--source", source().path, "--assets", "assets/sentomaru/x.json").first)
        assertEquals(4, run("--bundle", app.path, "--source", source().path, "--assets", "../fora.json").first)
        assertEquals(2, run("--bundle", app.path, "--assets", "assets/dados/catalogo.json").first)
        assertEquals(2, run("--bundle", app.path, "--bundle", app.path).first)
    }

    @Test fun aRebuildReplacesEveryOldEntry() {
        val app = bundle()
        val src = source()
        assertEquals(0, run("--bundle", app.path, "--source", src.path, "--assets", "assets/dados/catalogo.json,assets/textos.json").first)
        assertEquals(3, File(app, AssetEncryption.SEALED_DIR).listFiles()!!.size)
        assertEquals(0, run("--bundle", app.path, "--source", src.path, "--assets", "assets/dados/catalogo.json").first)
        assertEquals(2, File(app, AssetEncryption.SEALED_DIR).listFiles()!!.size)
        assertArrayEquals("""{"itens":[1,2,3]}""".toByteArray(), SealedReader(Dir(app), "br.com.ebees.lab.sealed", 42).bytes("assets/dados/catalogo.json"))
    }

    @Test fun helpExitsZero() {
        val (code, out, _) = run("--help")
        assertEquals(0, code)
        assertTrue(out.startsWith("usage: sentomaru seal-ios"))
    }
}
