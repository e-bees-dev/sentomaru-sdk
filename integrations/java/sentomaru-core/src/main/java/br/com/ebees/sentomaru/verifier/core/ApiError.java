package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Corpo de toda recusa que o adaptador escreve. Código e status nunca mudam; {@code attestationReason} só com 422, {@code challengeKind}
 * só com 401 {@code challenge-required}.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiError(
    @JsonProperty("code") String code,
    @JsonProperty("attestationReason") String attestationReason,
    @JsonProperty("challengeKind") String challengeKind) {

    public static ApiError of(String code) {
        return new ApiError(code, null, null);
    }
}
