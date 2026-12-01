package br.com.ebees.sentomaru.verifier.core;

/**
 * Evento de métrica de uma decisão. Rótulos fechados: operação (da rota), resultado (o motivo do PROCEED ou {@code refused}) e status.
 * Nunca leva sujeito, tenant, token nem corpo.
 */
public record DecisionEvent(String operation, String outcome, int status) {
}
