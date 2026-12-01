package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Tipos das rotas de repasse (inscrição só por envelope, B-I2; renovação de concessão J-04r). */
public final class Enrollment {
    private Enrollment() {
    }

    /** {@code POST challenges}: o chamador sai da sessão do consumidor, nunca do corpo do app. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ChallengeRequest(
        @JsonProperty("subject") String subject,
        @JsonProperty("tenant") String tenant,
        @JsonProperty("publicKeyPem") String publicKeyPem) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ChallengeResponse(
        @JsonProperty("challengeId") String challengeId,
        @JsonProperty("challenge") String challenge,
        @JsonProperty("attestationChallenge") String attestationChallenge,
        @JsonProperty("expiresAt") String expiresAt) {
    }

    /** {@code POST installations}: o envelope assinado pelo app, repassado como chegou. */
    public record Envelope(@JsonProperty("request") ForwardedMessage request) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record EnrollmentResponse(
        @JsonProperty("installationId") String installationId,
        @JsonProperty("sessionId") String sessionId,
        @JsonProperty("keyId") String keyId,
        @JsonProperty("subject") String subject,
        @JsonProperty("tenant") String tenant,
        @JsonProperty("hardwareStatus") String hardwareStatus,
        @JsonProperty("attestationStatus") String attestationStatus,
        @JsonProperty("attestationReason") String attestationReason,
        @JsonProperty("hardwareLevel") String hardwareLevel) {
    }

    /** Passo 1 da reatestação (D-12b): o desafio de uso único que o app põe na atestação da chave efêmera. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ReattestationChallengeResponse(
        @JsonProperty("challengeId") String challengeId,
        @JsonProperty("attestationChallenge") String attestationChallenge,
        @JsonProperty("expiresAt") String expiresAt) {
    }

    /** Passo 2 da reatestação: o registro. Consultivo, nunca uma autorização; passa ao app como veio. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ReattestationResponse(
        @JsonProperty("installationId") String installationId,
        @JsonProperty("challengeId") String challengeId,
        @JsonProperty("reattestedAt") String reattestedAt,
        @JsonProperty("hardwareStatus") String hardwareStatus,
        @JsonProperty("attestationStatus") String attestationStatus,
        @JsonProperty("attestationReason") String attestationReason,
        @JsonProperty("buildMatchState") String buildMatchState,
        @JsonProperty("buildMatchReason") String buildMatchReason,
        @JsonProperty("appIdentityState") String appIdentityState,
        @JsonProperty("appIdentityReason") String appIdentityReason,
        @JsonProperty("replayed") Boolean replayed) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RenewalResponse(
        @JsonProperty("installationId") String installationId,
        @JsonProperty("keyId") String keyId,
        @JsonProperty("sessionId") String sessionId,
        @JsonProperty("expiresAt") String expiresAt,
        @JsonProperty("ttlSeconds") Integer ttlSeconds,
        @JsonProperty("chainExpiresAt") String chainExpiresAt) {
    }
}
