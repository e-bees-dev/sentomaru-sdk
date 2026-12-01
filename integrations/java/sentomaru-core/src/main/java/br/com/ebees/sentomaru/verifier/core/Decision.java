package br.com.ebees.sentomaru.verifier.core;

/**
 * A decisão de uma requisição. Em {@link Kind#REFUSE}, {@link #statusCode()} e {@link #error()} são a resposta a escrever. Em
 * {@link Kind#PROCEED}, o chamador roda a operação exatamente uma vez.
 */
public record Decision(Kind kind, Reason reason, int statusCode, ApiError error, EvaluationResponse evaluation, String operationId,
                       Boolean firstAdmission, boolean stepUpProceeded) {

    public enum Kind { PROCEED, REFUSE }

    public enum Reason {
        NONE("none"),
        /** Sentomaru respondeu allow ou shadow (e o id de operação, se houver, é primeira admissão ou a rota permite repetição). */
        VERIFIED("verified"),
        /** Observe: a operação sempre roda. */
        OBSERVE("observe"),
        /** {@code enabled=false} (development, ou a chave de emergência reconhecida). */
        DISABLED("disabled"),
        /** Só development: Sentomaru fora do ar com {@code failOpen}. */
        FAIL_OPEN("fail_open"),
        /** Um desafio {@code step_up} cujo gancho do consumidor respondeu PROCEED. */
        STEP_UP_PROCEEDED("step_up_proceeded");

        private final String value;

        Reason(String value) {
            this.value = value;
        }

        public String value() {
            return value;
        }
    }

    public boolean proceeds() {
        return kind == Kind.PROCEED;
    }

    static Decision proceed(Reason reason, EvaluationResponse evaluation) {
        return new Decision(Kind.PROCEED, reason, 200, null, evaluation, operationIdOf(evaluation), firstAdmissionOf(evaluation), false);
    }

    static Decision refuse(int status, ApiError error, EvaluationResponse evaluation) {
        return new Decision(Kind.REFUSE, Reason.NONE, status, error, evaluation, operationIdOf(evaluation), firstAdmissionOf(evaluation), false);
    }

    Decision withStepUpProceeded() {
        return new Decision(kind, reason, statusCode, error, evaluation, operationId, firstAdmission, true);
    }

    private static String operationIdOf(EvaluationResponse e) {
        return e == null ? null : e.operationId();
    }

    private static Boolean firstAdmissionOf(EvaluationResponse e) {
        return e == null ? null : e.firstAdmission();
    }
}
