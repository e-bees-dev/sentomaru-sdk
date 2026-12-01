package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;

/**
 * Veredito do Sentomaru. {@code completionReceipt} é só repassado, como campo opaco: não é lido, validado nem confiado (decisão Q6;
 * o .NET 4.21.0 faz o mesmo).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record EvaluationResponse(
    @JsonProperty("proofStatus") String proofStatus,
    @JsonProperty("policyStatus") String policyStatus,
    @JsonProperty("recommendedAction") String recommendedAction,
    @JsonProperty("installationId") String installationId,
    @JsonProperty("sessionId") String sessionId,
    @JsonProperty("subject") String subject,
    @JsonProperty("tenant") String tenant,
    @JsonProperty("policyId") String policyId,
    @JsonProperty("policyVersion") String policyVersion,
    @JsonProperty("policyDigest") String policyDigest,
    @JsonProperty("policySource") String policySource,
    @JsonProperty("rulesMatched") List<String> rulesMatched,
    @JsonProperty("reasonCodes") List<String> reasonCodes,
    @JsonProperty("shadowMode") Boolean shadowMode,
    @JsonProperty("evaluatedAction") String evaluatedAction,
    @JsonProperty("operationId") String operationId,
    @JsonProperty("firstAdmission") Boolean firstAdmission,
    @JsonProperty("observedRules") List<String> observedRules,
    @JsonProperty("challengeKind") String challengeKind,
    @JsonProperty("completionReceipt") JsonNode completionReceipt) {
}
