package br.com.ebees.sentomaru.verifier.core;

/**
 * Como uma rota do consumidor trata uma operação. A operação vem da ROTA, nunca do cabeçalho assinado.
 *
 * @param operation            nome {@code ^[a-z0-9_-]{2,32}$}
 * @param assuranceLevel       {@code ZERO_TRUST} (padrão) ou {@code OBSERVE}
 * @param allowOperationReplay uma repetição de id de operação já admitido roda de novo em vez de 409
 * @param publicBaseUrl        sobrescreve a base pública só nesta rota
 * @param useChallengeHandler  {@code false} responde todo desafio com 401 (um gateway, sem sessão para step-up)
 */
public record Route(String operation, AssuranceLevel assuranceLevel, boolean allowOperationReplay, String publicBaseUrl,
                    boolean useChallengeHandler) {

    public enum AssuranceLevel {
        /** Padrão. A operação roda só com prova válida e veredito allow/shadow; prova ausente é 401. */
        ZERO_TRUST,
        /**
         * SÓ TELEMETRIA, NÃO PROTEGE. A operação sempre roda; com prova ela é avaliada e o veredito registrado. Quem omite os cabeçalhos
         * passa. Nunca é padrão: declare por operação que sabidamente fica sem proteção.
         */
        OBSERVE
    }

    public static Route of(String operation) {
        return new Route(operation, AssuranceLevel.ZERO_TRUST, false, null, true);
    }

    public Route withAssuranceLevel(AssuranceLevel level) {
        return new Route(operation, level, allowOperationReplay, publicBaseUrl, useChallengeHandler);
    }

    public Route withAllowOperationReplay(boolean allow) {
        return new Route(operation, assuranceLevel, allow, publicBaseUrl, useChallengeHandler);
    }

    public Route withPublicBaseUrl(String url) {
        return new Route(operation, assuranceLevel, allowOperationReplay, url, useChallengeHandler);
    }

    public Route withUseChallengeHandler(boolean use) {
        return new Route(operation, assuranceLevel, allowOperationReplay, publicBaseUrl, use);
    }
}
