package br.com.ebees.sentomaru.verifier.core;

import java.util.List;
import java.util.Set;

/**
 * Evento de métrica de uma decisão. Rótulos fechados: operação (da rota), resultado (o motivo do PROCEED ou {@code refused}), status e,
 * só na recusa, o código da recusa ({@code null} quando a operação segue). Nunca leva sujeito, tenant, token, caminho nem corpo, e fica no
 * processo do consumidor: nada vai ao Sentomaru.
 *
 * @param code um de {@link #CODES} ou {@code other} na recusa; {@code null} no PROCEED
 */
public record DecisionEvent(String operation, String outcome, int status, String code) {

    /**
     * Códigos de recusa aceitos como rótulo: os que o adaptador emite e os que o servidor Sentomaru documenta para a avaliação. Qualquer
     * outro (um reasonCode de política, um código novo do servidor) vira {@code other}, para o rótulo continuar fechado.
     */
    public static final List<String> CODES = List.of(
        "proof-required", "proof-invalid", "caller-context-missing", "body-limit", "forward-format", "integrity-unavailable", "integrity-error",
        "invalid-response", "operation-replayed", "challenge-required", "policy-denied", "message-format", "evaluation-format", "signals-format",
        "request-format", "route-format", "session-unavailable", "session-expired", "installation-suspended", "operation-context",
        "authentication-required", "replay", "hardware-not-proven", "rate-limited", "internal-error", "store-unavailable");

    private static final Set<String> KNOWN = Set.copyOf(CODES);

    /** Forma anterior, sem código (compatível com quem já cria o evento). */
    public DecisionEvent(String operation, String outcome, int status) {
        this(operation, outcome, status, null);
    }

    /** O código da recusa como rótulo fechado: conhecido, ou {@code other}. */
    public static String closedCode(String code) {
        return code != null && KNOWN.contains(code) ? code : "other";
    }
}
