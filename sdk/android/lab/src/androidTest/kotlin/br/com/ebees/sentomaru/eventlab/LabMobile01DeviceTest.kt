package br.com.ebees.sentomaru.eventlab

import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import androidx.test.ext.junit.runners.AndroidJUnit4

/**
 * MOBILE-01 no aparelho: retomada (processo novo ou em segundo plano) e queda/volta de rede. Só roda com `-e mobile01 retomada|rede`
 * (sem o argumento é ignorado, para o Device Farm não executar nem falhar). Quem derruba a rede e põe o app em segundo plano é o `adb`
 * do roteiro; aqui só se lê o resultado. Linhas na tag `SentomaruSmoke`, só nomes e resultados.
 */
@RunWith(AndroidJUnit4::class)
class LabMobile01DeviceTest {
    private fun run(mode: String, vararg actions: LabAction) {
        val arg = InstrumentationRegistry.getArguments().getString("mobile01")
        assumeTrue("sem -e mobile01 $mode", arg == mode)
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val cfg = LabConfig.parse(ctx.assets.open("lab-config.json").bufferedReader().use { it.readText() })
        fun out(text: String) {
            Log.i("SentomaruSmoke", "SMOKE $text")
            InstrumentationRegistry.getInstrumentation().sendStatus(2, android.os.Bundle().apply { putString("stream", "SMOKE $text\n") })
        }
        val runner = LabRunner(LabSdk(ctx), LabLog(logcat = { out(it) }, persist = {}, smokeSink = {})) { cfg }
        out("MOBILE01 $mode pid=${android.os.Process.myPid()}")
        actions.forEach { runner.execute(it) }
    }

    @Test fun retomada() = run("retomada", LabAction.RESUME_CHECK)

    @Test fun redeQuedaEVolta() = run("rede", LabAction.OFFLINE_RETRY)

    /** Prepara a identidade (enroll + 1 POST assinado) antes de pôr o app em segundo plano ou derrubar a rede. Não reseta ao fim. */
    @Test fun inscrever() = run("inscrever", LabAction.INITIALIZE, LabAction.ENROLL, LabAction.SIGNED_OK)
}
