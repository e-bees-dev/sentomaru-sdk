package br.com.ebees.sentomaru.lab

import android.content.Context
import br.com.ebees.sentomaru.kmp.AndroidReattestationConfig
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.ReattestationCapable
import br.com.ebees.sentomaru.kmp.ReattestationOutcome
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.createSentomaruClient

/**
 * A reatestação do módulo KMP no Android (K8): cria o cliente com as duas rotas do config e responde `client as? ReattestationCapable`.
 * Nada daqui foi executado em aparelho nem contra o HML; só o texto do resultado é testado no host.
 */
class AndroidLabReattest(private val context: Context) : LabReattestPlatform {
    override fun createClient(config: SentomaruConfig, routes: LabReattestRoutes): SentomaruClient =
        createSentomaruClient(config, PlatformContext(context), AndroidReattestationConfig(routes.challengeUrl, routes.submitUrl, routes.minIntervalSeconds))

    override fun capabilityOf(client: SentomaruClient): LabReattest? = (client as? ReattestationCapable)?.let { cap ->
        object : LabReattest {
            override suspend fun due(): Boolean = cap.reattestationDue()
            override suspend fun reattestIfDue(): String = describeReattestation(cap.reattestIfDue())
        }
    }
}

/** Só estados e códigos (palavras do servidor); nenhum identificador de instalação, desafio, chave ou data entra no texto. */
internal fun describeReattestation(o: ReattestationOutcome): String = when (o) {
    is ReattestationOutcome.Completed ->
        "Completed hardwareStatus=${statusWord(o.hardwareStatus)} attestationStatus=${statusWord(o.attestationStatus)}" +
            " buildMatch=${statusWord(o.buildMatchState)} appIdentity=${statusWord(o.appIdentityState)} replayed=${o.replayed}"
    is ReattestationOutcome.NotNow -> "NotNow ${statusWord(o.reason)}"
    is ReattestationOutcome.Refused -> "Refused ${statusWord(o.code)} HTTP ${o.status}"
}
