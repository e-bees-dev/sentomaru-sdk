package br.com.ebees.sentomaru.protect

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import java.io.File
import java.util.zip.ZipFile

/**
 * G-07 (G-07 spec), read-only: which classes of the app's base DEX **call** an SDK install
 * line, as opposed to [DexScan], which only sees that a class is **defined**. A call site is an `invoke-static` (or
 * `invoke-static/range`) whose method reference is `Lbr/com/ebees/sentomaru/sdk/transport/SentomaruTransportKt;->addSentomaru`
 * (any overload; the OkHttp `addSentomaru` extension) or `SentomaruUrlConnection;->send`, made from a class **outside**
 * the SDK's own transport package. The SDK keeps both names in the app (consumer rules: `-keep` of `SentomaruTransportKt`,
 * `-keepnames` of `SentomaruUrlConnection`), so the reference survives R8 and a caller in the app is visible.
 *
 * What a call site proves: some code of the app **references** the install line. It does not prove the code runs, that it
 * runs on every `OkHttpClient`/connection, that the routes cover the app's traffic, or that the call is not dead code kept
 * alive. Absence of a call site proves nothing when [Result.skipped] (a DEX was not read). Nothing is written, and
 * nothing here changes the protection report: it is a verifier a later slice may wire to the report (decision of the owner).
 */
internal object DexCallSites {
    const val OKHTTP_CLASS = "Lbr/com/ebees/sentomaru/sdk/transport/SentomaruTransportKt;"
    const val OKHTTP_METHOD = "addSentomaru"
    const val URLCONNECTION_CLASS = "Lbr/com/ebees/sentomaru/sdk/transport/SentomaruUrlConnection;"
    const val URLCONNECTION_METHOD = "send"
    /** Calls made from here are the SDK's own (the overloads call each other) and prove nothing about the app. */
    const val SDK_TRANSPORT_PACKAGE = "Lbr/com/ebees/sentomaru/sdk/transport/"

    /** The targets, as `Lpkg/Class;->name`. */
    val TARGETS: Set<String> = setOf("$OKHTTP_CLASS->$OKHTTP_METHOD", "$URLCONNECTION_CLASS->$URLCONNECTION_METHOD")

    /** [callers]: target (`Lpkg/Class;->name`) to the descriptors of the app classes that call it. */
    class Result(val callers: Map<String, Set<String>>, val skipped: Boolean) {
        fun callsOkHttpLine(): Boolean = callers["$OKHTTP_CLASS->$OKHTTP_METHOD"].orEmpty().isNotEmpty()
        fun callsUrlConnectionLine(): Boolean = callers["$URLCONNECTION_CLASS->$URLCONNECTION_METHOD"].orEmpty().isNotEmpty()
    }

    fun scan(file: File, kind: ArtifactKind): Result {
        val pattern = if (kind == ArtifactKind.AAB) Regex("""base/dex/classes\d*\.dex""") else Regex("""classes\d*\.dex""")
        val callers = TARGETS.associateWith { sortedSetOf<String>() }
        var skipped = false
        try {
            ZipFile(file).use { zip ->
                val all = zip.entries().asSequence().filter { pattern.matches(it.name) }.toList()
                if (all.size > DexScan.MAX_DEX_FILES) skipped = true
                for (entry in all.take(DexScan.MAX_DEX_FILES)) {
                    if (entry.size > DexScan.MAX_DEX_BYTES) { skipped = true; continue }
                    val bytes = zip.getInputStream(entry).use { it.readNBytes(DexScan.MAX_DEX_BYTES + 1) }
                    if (bytes.size > DexScan.MAX_DEX_BYTES || !DexScan.wellFormed(bytes)) { skipped = true; continue }
                    if (!collect(bytes, callers)) skipped = true
                }
            }
        } catch (e: OutOfMemoryError) {
            throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "${NetworkSigning.id}: the app DEX could not be read within memory")
        }
        return Result(callers, skipped)
    }

    /** Adds the call sites of one DEX to [into]; false when the DEX could not be decoded (absence then proves nothing). */
    internal fun collect(dex: ByteArray, into: Map<String, MutableSet<String>>): Boolean = try {
        for (cls in DexRoundTrip.read(dex).classes) {
            if (cls.type.startsWith(SDK_TRANSPORT_PACKAGE)) continue
            for (method in cls.methods) {
                val impl = method.implementation ?: continue
                for (insn in impl.instructions) {
                    if (insn.opcode != Opcode.INVOKE_STATIC && insn.opcode != Opcode.INVOKE_STATIC_RANGE) continue
                    val ref = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    into["${ref.definingClass}->${ref.name}"]?.add(cls.type)
                }
            }
        }
        true
    } catch (e: Exception) {
        false
    }
}
