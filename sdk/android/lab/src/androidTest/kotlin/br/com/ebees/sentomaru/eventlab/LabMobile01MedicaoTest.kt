package br.com.ebees.sentomaru.eventlab

import android.content.Context
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * MOBILE-01, medição no aparelho: (1) segundo plano por N minutos e retomada; (2) queda de rede (modo avião) no enroll, no POST assinado
 * e na renovação. Só roda com `-e mobile01 fundo -e minutos N` ou `-e mobile01 redefases` (sem o argumento é ignorado). A identidade
 * já deve existir (`inscrever`). Quem liga e desliga o modo avião é o `adb` do roteiro: o teste imprime `AGUARDO-QUEDA <fase>` e
 * `AGUARDO-VOLTA <fase>` e espera a rede cair/voltar. Só nomes, contagens e classes de erro; a sessão entra só como resumo comparado em memória.
 */
@RunWith(AndroidJUnit4::class)
class LabMobile01MedicaoTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val ctx: Context = inst.targetContext

    private fun out(text: String) {
        Log.i("SentomaruSmoke", "SMOKE $text")
        inst.sendStatus(2, android.os.Bundle().apply { putString("stream", "SMOKE $text\n") })
    }

    /** O app não tem ACCESS_NETWORK_STATE: a prova de rede é uma conexão TCP ao host do HML (porta 443, 3 s). */
    private fun online(): Boolean {
        val host = LabConfig.parse(ctx.assets.open("lab-config.json").bufferedReader().use { it.readText() }).allowedHost
        return try { java.net.Socket().use { it.connect(java.net.InetSocketAddress(host, 443), 3000) }; true } catch (_: java.io.IOException) { false }
    }

    private fun waitNet(up: Boolean, phase: String, timeoutMs: Long = 180_000) {
        out((if (up) "AGUARDO-VOLTA " else "AGUARDO-QUEDA ") + phase)
        val end = System.currentTimeMillis() + timeoutMs
        while (online() != up) {
            check(System.currentTimeMillis() < end) { "rede nao ${if (up) "voltou" else "caiu"} em $phase" }
            Thread.sleep(500)
        }
        Thread.sleep(2000)
    }

    private fun sdk(): Pair<LabSdk, LabConfig> {
        val cfg = LabConfig.parse(ctx.assets.open("lab-config.json").bufferedReader().use { it.readText() })
        return LabSdk(ctx).also { it.initialize(cfg) } to cfg
    }

    private fun <T> attempt(name: String, sdk: LabSdk, body: () -> T): Result<T> {
        val before = sdk.attempts()
        val r = runCatching(body)
        val kind = r.exceptionOrNull()?.let { e -> (e as? br.com.ebees.sentomaru.core.SentomaruException)?.error?.code ?: e.javaClass.simpleName }
        out("$name ${if (r.isSuccess) "OK" else "ERRO $kind"} tentativas_de_rede=${sdk.attempts() - before}")
        return r
    }

    @Test fun fundo() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("mobile01") == "fundo")
        val minutes = InstrumentationRegistry.getArguments().getString("minutos")!!.toLong()
        val (sdk, cfg) = sdk()
        out("MEDICAO fundo ${minutes}min pid=${android.os.Process.myPid()} estado=${sdk.state()}")
        assertEquals("Enrolled", sdk.state())
        val f0 = sdk.sessionFingerprint(); val due0 = sdk.reattestationDue()
        out("antes sessao=${f0 != null} reatestacao_devida=$due0")
        Thread.sleep(minutes * 60_000)
        val f1 = sdk.sessionFingerprint()
        out("depois_da_espera estado=${sdk.state()} sessao_igual=${f0 == f1} reatestacao_devida=${sdk.reattestationDue()}")
        val signed = attempt("POST assinado e avaliado", sdk) { sdk.post(LabRequest(cfg.signedUrl, "{\"lab\":\"fundo\"}", cfg.operation, includeSignals = true)) }
        signed.getOrNull()?.let { out("POST assinado e avaliado HTTP ${it.status}${it.code?.let { c -> " [$c]" } ?: ""}") }
        val f2 = sdk.sessionFingerprint()
        out("depois_do_POST sessao_igual_a_antes=${f0 == f2} reatestacao_devida=${sdk.reattestationDue()}")
        attempt("renovar sessao", sdk) { sdk.renewSession() }
        out("depois_da_renovacao sessao_igual_a_antes=${f0 == sdk.sessionFingerprint()}")
    }

    @Test fun redefases() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("mobile01") == "redefases")
        val (sdk, cfg) = sdk()
        assertEquals("Enrolled", sdk.state())
        out("MEDICAO rede pid=${android.os.Process.myPid()}")

        // Fase 1: queda durante o enroll (o desafio vem antes, com rede; a inscrição assinada é o que sai sem rede).
        sdk.reset()
        val ch = sdk.fetchChallenge()
        waitNet(false, "1-enroll")
        attempt("enroll sem rede", sdk) { sdk.enroll(ch) }
        out("depois_do_enroll_sem_rede estado=${sdk.state()}")
        waitNet(true, "1-enroll")
        attempt("enroll de novo com o mesmo desafio", sdk) { sdk.enroll(ch) }
        if (sdk.state() != "Enrolled") { sdk.reset(); attempt("reinscrever com desafio novo", sdk) { sdk.enroll(sdk.fetchChallenge()) } }
        out("fim_fase1 estado=${sdk.state()}")

        // Fase 2: queda durante o POST assinado (interceptor do SDK) e durante o envio de um pedido já assinado.
        val f0 = sdk.sessionFingerprint()
        val frozen = sdk.signFrozen(LabRequest(cfg.signedUrl, "{\"lab\":\"rede2\"}", cfg.operation))
        waitNet(false, "2-post")
        attempt("POST assinado sem rede", sdk) { sdk.post(LabRequest(cfg.signedUrl, "{\"lab\":\"rede2\"}", cfg.operation)) }
        attempt("envio do pedido ja assinado sem rede", sdk) { sdk.sendFrozen(frozen, null) }
        waitNet(true, "2-post")
        val parado = sdk.attempts(); Thread.sleep(15_000)
        out("sem_reenvio_automatico apos_volta=${sdk.attempts() == parado}")
        attempt("POST assinado apos a volta", sdk) { sdk.post(LabRequest(cfg.signedUrl, "{\"lab\":\"rede2b\"}", cfg.operation)) }
            .getOrNull()?.let { out("POST apos a volta HTTP ${it.status}") }
        out("fim_fase2 sessao_igual=${f0 == sdk.sessionFingerprint()} estado=${sdk.state()}")

        // Fase 3: queda durante a renovação.
        val g0 = sdk.sessionFingerprint()
        waitNet(false, "3-renovacao")
        attempt("renovar sessao sem rede", sdk) { sdk.renewSession() }
        out("depois_da_renovacao_sem_rede estado=${sdk.state()} sessao_igual=${g0 == sdk.sessionFingerprint()}")
        waitNet(true, "3-renovacao")
        attempt("renovar sessao apos a volta", sdk) { sdk.renewSession() }
        out("fim_fase3 estado=${sdk.state()} sessao_mudou=${g0 != sdk.sessionFingerprint()}")
    }

    /**
     * `-e mobile01 reenvio`: (1) assina online, derruba a rede, tenta enviar o pedido assinado (falha de rede), a rede volta e o MESMO pedido
     * é reenviado duas vezes à mão; o SDK não reenvia sozinho. (2) avaliação com sinais, no build em que isto roda.
     */
    @Test fun reenvio() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("mobile01") == "reenvio")
        val (sdk, cfg) = sdk()
        assertEquals("Enrolled", sdk.state())
        val debuggable = (ctx.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        out("MEDICAO reenvio pid=${android.os.Process.myPid()} debuggable=$debuggable")
        val frozen = sdk.signFrozen(LabRequest(cfg.signedUrl, "{\"lab\":\"reenvio\"}", cfg.operation))
        out("assinado_online cabecalhos=${frozen.headerNames().size}")
        waitNet(false, "4-reenvio")
        attempt("envio do assinado sem rede", sdk) { sdk.sendFrozen(frozen, null) }
        waitNet(true, "4-reenvio")
        val parado = sdk.attempts(); Thread.sleep(15_000)
        out("sem_reenvio_automatico apos_volta=${sdk.attempts() == parado}")
        for (n in 1..2) {
            val r = attempt("reenvio manual $n do mesmo assinado", sdk) { sdk.sendFrozen(frozen, null) }
            r.getOrNull()?.let { out("reenvio manual $n resposta HTTP ${it.status}${it.code?.let { c -> " [$c]" } ?: ""}") }
        }
        val ev = attempt("avaliacao com sinais", sdk) { sdk.post(LabRequest(cfg.signedUrl, "{\"lab\":\"avaliacao\"}", cfg.operation, includeSignals = true)) }
        ev.getOrNull()?.let { out("avaliacao com sinais HTTP ${it.status}${it.code?.let { c -> " [$c]" } ?: ""}") }
        val ev2 = attempt("avaliacao sem sinais", sdk) { sdk.post(LabRequest(cfg.signedUrl, "{\"lab\":\"semsinais\"}", cfg.operation)) }
        ev2.getOrNull()?.let { out("avaliacao sem sinais HTTP ${it.status}${it.code?.let { c -> " [$c]" } ?: ""}") }
    }

    /**
     * `-e mobile01 expirado`: assina um pedido (vida de 60 s no SDK; o servidor aceita até `expires` e recusa `created` com mais de 90 s),
     * NÃO o envia, e o reenvia com ~75 s (depois do `expires`) e ~100 s (depois dos 90 s). Esperado: recusa de prova nas duas.
     */
    @Test fun expirado() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("mobile01") == "expirado")
        val (sdk, cfg) = sdk()
        assertEquals("Enrolled", sdk.state())
        out("MEDICAO expirado pid=${android.os.Process.myPid()} debuggable=${(ctx.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0}")
        val t0 = System.currentTimeMillis()
        val frozen = sdk.signFrozen(LabRequest(cfg.signedUrl, "{\"lab\":\"expirado\"}", cfg.operation))
        for (alvo in listOf(75L, 100L)) {
            Thread.sleep(((alvo * 1000) - (System.currentTimeMillis() - t0)).coerceAtLeast(0))
            val idade = (System.currentTimeMillis() - t0) / 1000
            val r = attempt("reenvio do assinado com ${alvo}s", sdk) { sdk.sendFrozen(frozen, null) }
            r.getOrNull()?.let { out("reenvio com ${alvo}s (idade ${idade}s) HTTP ${it.status}${it.code?.let { c -> " [$c]" } ?: ""}") }
        }
        val novo = attempt("nova chamada do app (reassina)", sdk) { sdk.post(LabRequest(cfg.signedUrl, "{\"lab\":\"depois\"}", cfg.operation)) }
        novo.getOrNull()?.let { out("nova chamada HTTP ${it.status}") }
    }
}
