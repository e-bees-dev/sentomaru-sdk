package br.com.ebees.sentomaru.verifier.core;

/**
 * Liberação do id de operação depois de uma falha do efeito (paridade com o .NET 4.21.0, J-01f). O id admitido pela PRIMEIRA vez é
 * liberado quando a operação terminou em exceção não tratada ou em resposta 5xx; sem isto, a nova tentativa do app seria recusada
 * (409 {@code operation-replayed}) por 24 h. 2xx e 4xx nunca liberam: o efeito foi aplicado ou o app errou, e repetir o id seria um replay.
 * Melhor esforço: uma falha da liberação é registrada e nunca troca a resposta da operação.
 */
public final class OperationRelease {
    private OperationRelease() {
    }

    /** Verdadeiro se, para esta decisão e este desfecho, o id deve ser liberado. */
    public static boolean shouldRelease(Decision decision, int responseStatus, boolean threw) {
        if (decision == null || !decision.proceeds() || decision.reason() != Decision.Reason.VERIFIED) {
            return false;
        }
        EvaluationResponse evaluation = decision.evaluation();
        if (evaluation == null || !Boolean.TRUE.equals(decision.firstAdmission()) || decision.operationId() == null
            || evaluation.installationId() == null) {
            return false;
        }
        return threw || responseStatus >= 500;
    }

    /** Libera se for o caso. Nunca lança. Síncrono: acrescenta até {@link HttpSentomaruClient#RELEASE_TIMEOUT_MS} à resposta de erro. */
    public static void releaseIfNeeded(SentomaruClient client, SentomaruLogger log, Decision decision, int responseStatus, boolean threw) {
        if (client == null || !shouldRelease(decision, responseStatus, threw)) {
            return;
        }
        try {
            ClientResult<Boolean> released = client.releaseOperation(decision.evaluation().installationId(), decision.operationId());
            if (released == null || !released.ok()) {
                log.warn("Sentomaru: não liberou o id de operação (" + (released == null ? "sem resposta" : released.code()) + ").");
            }
        } catch (RuntimeException e) {
            log.warn("Sentomaru: a liberação do id de operação falhou: " + e.getClass().getSimpleName() + ".");
        }
    }
}
