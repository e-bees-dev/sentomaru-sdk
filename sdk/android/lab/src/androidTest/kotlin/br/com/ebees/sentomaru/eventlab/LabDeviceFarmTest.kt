package br.com.ebees.sentomaru.eventlab

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Pacote de teste do AWS Device Farm (instrumentação). Roda no processo do app (release, não depurável), então não precisa de
 * `run-as` nem de `adb`: executa o `LabRunner` real e IMPRIME cada linha do lab em `SMOKE <linha>` (logcat, tag `SentomaruSmoke`) e na
 * saída do teste (`Bundle` de status, aparece no log do Device Farm). Só nomes e resultados; nunca sinal, sessionId, chave,
 * assinatura, desafio ou token (o próprio `LabLog` já filtra). Exige `lab-config.json` de HML nos assets do APK; sem ele, falha cedo.
 * Só HML: `LabConfig.requireHml()` recusa o resto antes de criar o SDK.
 */
@RunWith(AndroidJUnit4::class)
class LabDeviceFarmTest {
    private val lines = ArrayList<String>()
    private var n = 0

    private fun out(text: String) {
        Log.i("SentomaruSmoke", "SMOKE $text")
        println("SMOKE $text")
        InstrumentationRegistry.getInstrumentation().sendStatus(2, android.os.Bundle().apply {
            putString("stream", "SMOKE $text\n"); putString("sentomaru.line." + (++n).toString().padStart(3, '0'), text)
        })
    }

    /**
     * `SMOKE Assinatura app=<sha256> teste=<sha256> uid_pacotes=<n>` (hash de cada certificado de assinatura, separados por vírgula se houver mais de um)
     * e uma linha com os nomes dos pacotes que compartilham o UID do processo. O hash é impresso inteiro aqui (não passa pelo `LabLog`).
     */
    private fun signingLines(ctx: android.content.Context) {
        val inst = InstrumentationRegistry.getInstrumentation()
        val app = PackageSigning.certHashes(ctx.packageManager, ctx.packageName)
        val testPkg = inst.context.packageName
        val test = PackageSigning.certHashes(inst.context.packageManager, testPkg)
        val uid = PackageSigning.uidPackages(ctx.packageManager, android.os.Process.myUid())
        fun show(l: List<String>) = if (l.isEmpty()) "indisponivel" else l.joinToString(",")
        out("Assinatura app=${show(app)} teste=${show(test)} uid_pacotes=${uid.size}")
        out("Pacotes do uid: " + uid.joinToString(",") + " (teste=" + PackageSigning.safeName(testPkg) + ")")
    }

    @Test
    fun roteiroCompleto() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val json = ctx.assets.open("lab-config.json").bufferedReader().use { it.readText() }
        val cfg = LabConfig.parse(json)
        val seen = lines
        val capture = LabLog(logcat = { seen.add(it); out(it) }, persist = {}, smokeSink = { out(it) })
        val runner = LabRunner(LabSdk(ctx), capture) { cfg }
        out("INICIO app=${ctx.packageName}")
        signingLines(ctx)
        runner.execute(LabAction.DEVICE_INFO)
        runner.execute(LabAction.SMOKE)
        runner.execute(LabAction.RUN_ALL)
        runner.runPolicyEvents()
        runner.execute(LabAction.RESET)
        out("FIM linhas=${seen.size} E=${seen.count { Regex("^E\\d\\d[ab]? ").containsMatchIn(it) }}")
        // O teste só falha se o roteiro nem chegou ao fim; os resultados esperados de cada evento são lidos no log (o servidor decide).
        assertTrue("o roteiro nao terminou", seen.any { it.startsWith("FIM DOS EVENTOS") || it.startsWith("EVENTOS DAS POLÍTICAS ERRO") })
    }
}
