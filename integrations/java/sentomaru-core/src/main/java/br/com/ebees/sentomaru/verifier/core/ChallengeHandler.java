package br.com.ebees.sentomaru.verifier.core;

import java.util.List;

/**
 * Gancho opcional do consumidor para um desafio {@code step_up} (nunca para {@code reattest}, que o Sentomaru confere sozinho, nem para
 * um tipo que o adaptador não conhece). Uma requisição com id de operação assinado nunca chega ao gancho. Gancho que lança recusa.
 */
@FunctionalInterface
public interface ChallengeHandler {
    Decision handle(Context context) throws Exception;

    enum Decision {
        /** Padrão: 401 {@code challenge-required}. */
        REFUSE,
        /** O consumidor já fez o step-up na sua própria sessão: a operação roda. */
        PROCEED
    }

    record Context(String operation, String challengeKind, List<String> reasonCodes, RequestView request) {
    }
}
