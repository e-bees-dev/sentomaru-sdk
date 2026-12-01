package br.com.ebees.sentomaru.protect

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** G-07: the call-site mark of the SDK install line in a DEX fixture (no protect output changes). */
class DexCallSitesTest {
    @get:Rule val tmp = TemporaryFolder()

    private val okhttpRef = ImmutableMethodReference(DexCallSites.OKHTTP_CLASS, "addSentomaru",
        listOf("Lokhttp3/OkHttpClient\$Builder;", "Lbr/com/ebees/sentomaru/sdk/SentomaruClient;"), "Lokhttp3/OkHttpClient\$Builder;")
    private val urlRef = ImmutableMethodReference(DexCallSites.URLCONNECTION_CLASS, "send",
        listOf("Lbr/com/ebees/sentomaru/sdk/SentomaruClient;"), "V")

    private fun caller(type: String, vararg calls: ImmutableMethodReference, range: Boolean = false): ImmutableClassDef {
        val insns = calls.map {
            if (range) ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0, it.parameterTypes.size, it)
            else ImmutableInstruction35c(Opcode.INVOKE_STATIC, it.parameterTypes.size, 0, 0, 0, 0, 0, it)
        } + ImmutableInstruction10x(Opcode.RETURN_VOID)
        val method = ImmutableMethod(type, "run", emptyList<ImmutableMethodParameter>(), "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
            emptySet(), null, ImmutableMethodImplementation(4, insns, null, null))
        return ImmutableClassDef(type, AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList<String>(), null, emptySet(), emptyList(), listOf(method))
    }

    private fun dexOf(vararg classes: ImmutableClassDef): ByteArray = DexRoundTrip.write(ImmutableDexFile(Opcodes.getDefault(), classes.toList()))

    private fun zip(name: String, vararg entries: Pair<String, ByteArray>): File = tmp.newFile(name).also { f ->
        ZipOutputStream(f.outputStream()).use { z -> for ((n, b) in entries) { z.putNextEntry(ZipEntry(n)); z.write(b); z.closeEntry() } }
    }

    @Test fun anAppClassCallingTheOkHttpLineIsTheMark() {
        val apk = zip("a.apk", "classes.dex" to dexOf(caller("Lbr/com/example/Net;", okhttpRef)))
        val r = DexCallSites.scan(apk, ArtifactKind.APK)
        assertTrue(r.callsOkHttpLine()); assertFalse(r.callsUrlConnectionLine()); assertFalse(r.skipped)
        assertEquals(setOf("Lbr/com/example/Net;"), r.callers["${DexCallSites.OKHTTP_CLASS}->addSentomaru"])
    }

    @Test fun theRangeFormAndTheUrlConnectionLineCount() {
        val apk = zip("b.apk", "classes.dex" to dexOf(caller("Lbr/com/example/A;", urlRef), caller("Lbr/com/example/B;", okhttpRef, range = true)))
        val r = DexCallSites.scan(apk, ArtifactKind.APK)
        assertTrue(r.callsUrlConnectionLine()); assertTrue(r.callsOkHttpLine())
    }

    @Test fun theSdkCallingItselfIsNotTheMark() {
        val apk = zip("c.apk", "classes.dex" to dexOf(caller("${DexCallSites.OKHTTP_CLASS.dropLast(1)};", okhttpRef)))
        val r = DexCallSites.scan(apk, ArtifactKind.APK)
        assertFalse(r.callsOkHttpLine()); assertFalse(r.skipped)
    }

    @Test fun anUnrelatedCallOrNoCallIsNoMark() {
        val other = ImmutableMethodReference("Lbr/com/example/Util;", "addSentomaru", emptyList<String>(), "V")
        val apk = zip("d.apk", "classes.dex" to dexOf(caller("Lbr/com/example/A;", other)))
        val r = DexCallSites.scan(apk, ArtifactKind.APK)
        assertFalse(r.callsOkHttpLine()); assertFalse(r.callsUrlConnectionLine()); assertFalse(r.skipped)
    }

    @Test fun anAabReadsOnlyTheBaseModuleAndASecondDexCounts() {
        val aab = zip("e.aab", "base/dex/classes.dex" to dexOf(caller("Lbr/com/example/A;", urlRef)),
            "base/dex/classes2.dex" to dexOf(caller("Lbr/com/example/B;", okhttpRef)),
            "feature/dex/classes.dex" to dexOf(caller("Lbr/com/example/F;", okhttpRef)))
        val r = DexCallSites.scan(aab, ArtifactKind.AAB)
        assertEquals(setOf("Lbr/com/example/B;"), r.callers["${DexCallSites.OKHTTP_CLASS}->addSentomaru"])
        assertTrue(r.callsUrlConnectionLine())
    }

    @Test fun aDexThatCannotBeReadIsSkippedNeverReadAsAbsence() {
        val apk = zip("f.apk", "classes.dex" to "not a dex".toByteArray())
        val r = DexCallSites.scan(apk, ArtifactKind.APK)
        assertTrue(r.skipped); assertFalse(r.callsOkHttpLine())
    }
}
