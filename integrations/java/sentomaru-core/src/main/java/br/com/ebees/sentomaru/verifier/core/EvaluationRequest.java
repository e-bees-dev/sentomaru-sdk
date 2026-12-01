package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Corpo de {@code POST /v1/{org}/{app}/{env}/evaluations}. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record EvaluationRequest(
    @JsonProperty("operation") String operation,
    @JsonProperty("request") ForwardedMessage request,
    @JsonProperty("context") CallerContext context,
    @JsonProperty("externalTokenBindingHash") String externalTokenBindingHash) {
}
