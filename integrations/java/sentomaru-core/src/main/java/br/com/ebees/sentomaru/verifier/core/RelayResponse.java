package br.com.ebees.sentomaru.verifier.core;

import java.util.Map;

/** Resposta de uma rota de repasse: status, corpo (objeto serializável em JSON) e cabeçalhos extras (só {@code Retry-After}). */
public record RelayResponse(int status, Object body, Map<String, String> headers) {
    static RelayResponse of(int status, ApiError error) {
        return new RelayResponse(status, error, Map.of());
    }
}
