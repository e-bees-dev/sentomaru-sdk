package br.com.ebees.sentomaru.verifier.core;

/** O Sentomaru visto pelo pipeline e pelo repasse. Bloqueante: o Servlet é bloqueante; o prazo vem da configuração. */
public interface SentomaruClient {
    ClientResult<EvaluationResponse> evaluate(EvaluationRequest request);

    ClientResult<Enrollment.ChallengeResponse> issueChallenge(Enrollment.ChallengeRequest request);

    ClientResult<Enrollment.EnrollmentResponse> completeEnrollment(Enrollment.Envelope envelope);

    ClientResult<Enrollment.RenewalResponse> renewSession(Enrollment.Envelope envelope);

    /** Passo 1 da reatestação assinada pelo app (D-12b); o corpo do app é {@code {}}. */
    ClientResult<Enrollment.ReattestationChallengeResponse> issueReattestationChallenge(Enrollment.Envelope envelope);

    /** Passo 2 da reatestação: a nova cadeia de atestação da chave efêmera sob o desafio. */
    ClientResult<Enrollment.ReattestationResponse> reattest(Enrollment.Envelope envelope);

    /**
     * Libera um id de operação admitido (primeira admissão) cujo efeito o consumidor não pôde aplicar, para que a nova tentativa do app
     * não seja recusada por 24 h. Chamada de melhor esforço, com prazo próprio ({@link HttpSentomaruClient#RELEASE_TIMEOUT_MS}).
     */
    ClientResult<Boolean> releaseOperation(String installationId, String operationId);
}
