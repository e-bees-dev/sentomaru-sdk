package br.com.ebees.sentomaru.verifier.core;

import java.util.Map;

/**
 * Sujeito e tenant da sessão autenticada pelo CONSUMIDOR. O padrão lê as claims configuradas ({@code subjectClaims},
 * {@code tenantClaims}); um resolvedor próprio lê onde o consumidor guarda isso. Valor vazio ou um marcador {@code anonymous}/
 * {@code default} é recusado depois (403 {@code caller-context-missing}).
 */
@FunctionalInterface
public interface CallerResolver {
    CallerContext resolve(Map<String, String> claims, RequestView request);

    /** O resolvedor padrão: a primeira claim não vazia de cada lista. */
    static CallerResolver fromClaims(SentomaruConfig config) {
        return (claims, request) -> new CallerContext(first(claims, config.subjectClaims()), first(claims, config.tenantClaims()));
    }

    private static String first(Map<String, String> claims, Iterable<String> names) {
        if (claims == null) {
            return "";
        }
        for (String name : names) {
            String value = claims.get(name);
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return "";
    }
}
