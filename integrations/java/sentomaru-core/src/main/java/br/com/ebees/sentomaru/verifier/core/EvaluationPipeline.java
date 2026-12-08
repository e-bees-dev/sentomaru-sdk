package br.com.ebees.sentomaru.verifier.core;

import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * A decisão de uma requisição, sem framework: o que a anotação/filtro responde para a mesma requisição. Uma chamada avalia no máximo
 * uma vez (um nonce). O que acontece depois da operação fica com o chamador.
 */
public final class EvaluationPipeline {
    private static final Pattern OPERATION = Pattern.compile("^[a-z0-9_-]{2,32}$");

    private final SentomaruConfig config;
    private final SentomaruClient client;
    private final Notices notices;
    private final CallerResolver callerResolver;
    private final ChallengeHandler challengeHandler;
    private final Consumer<DecisionEvent> onDecision;
    private final SentomaruLogger log;

    /**
     * @param client           {@code null} é configuração incompleta: a operação protegida responde 503, nunca abre
     * @param callerResolver   {@code null} usa {@link CallerResolver#fromClaims}
     * @param challengeHandler {@code null} responde todo desafio com 401
     * @param onDecision       métrica, {@code null} desliga; uma falha dela nunca muda a decisão
     */
    public EvaluationPipeline(SentomaruConfig config, SentomaruClient client, Notices notices, CallerResolver callerResolver,
                              ChallengeHandler challengeHandler, Consumer<DecisionEvent> onDecision) {
        this.config = config;
        this.client = client;
        this.notices = notices == null ? new Notices() : notices;
        this.callerResolver = callerResolver == null ? CallerResolver.fromClaims(config) : callerResolver;
        this.challengeHandler = challengeHandler;
        this.onDecision = onDecision;
        this.log = config.logger();
    }

    /**
     * @param claims as claims do principal que o consumidor já autenticou (ou {@code null} se não há sessão); nunca um token cru
     */
    public Decision decide(RequestView request, Map<String, String> claims, Route route) {
        String operation = route.operation();
        if (operation == null || !OPERATION.matcher(operation).matches()) {
            log.error("Sentomaru: nome de operação inválido na rota (use ^[a-z0-9_-]{2,32}$); recusando.");
            return record("invalid", refusal(503, "integrity-unavailable"));
        }
        return record(operation, decideCore(request, claims, route));
    }

    private Decision decideCore(RequestView request, Map<String, String> claims, Route route) {
        String operation = route.operation();
        if (!config.enabled()) {
            if (config.development()) {
                log.warn("Sentomaru desabilitado (development); " + operation + " está sem proteção.");
                return Decision.proceed(Decision.Reason.DISABLED, null);
            }
            if (!config.disabledAcknowledged()) {
                log.error("Sentomaru enabled=false sem disabledAcknowledged fora de development; recusando " + operation + ".");
                return refusal(503, "integrity-unavailable");
            }
            log.error("Sentomaru DESABILITADO (chave de emergência reconhecida): " + operation + " roda sem verificação.");
            return Decision.proceed(Decision.Reason.DISABLED, null);
        }

        boolean hasProof = EnvelopeBuilder.hasProofHeaders(request);
        if (route.assuranceLevel() == Route.AssuranceLevel.OBSERVE) {
            EvaluationResponse observed = observeOnly(request, claims, route, hasProof);
            return Decision.proceed(Decision.Reason.OBSERVE, observed);
        }
        if (client == null) {
            log.error("Cliente Sentomaru não configurado; recusando a operação protegida " + operation + ".");
            return refusal(503, "integrity-unavailable");
        }
        // Prova ausente é sempre 401: failOpen cobre queda do Sentomaru, nunca prova ausente.
        if (!hasProof) {
            return refusal(401, "proof-required");
        }
        CallerContext caller = callerFor(request, claims, operation);
        if (caller == null) {
            return refusal(403, "caller-context-missing");
        }

        Evaluated result = evaluateGuarded(request, claims, route, caller);
        if (result.bodyLimit()) {
            return refusal(413, "body-limit");
        }
        ClientResult<EvaluationResponse> r = result.result();
        if (!r.ok()) {
            return refuseFailure(r, operation);
        }

        EvaluationResponse evaluation = r.value();
        if ("default".equals(evaluation.policySource()) && notices.firstDefaultPolicy()) {
            log.warn("Sentomaru: nenhuma política publicada para este escopo; vale a política padrão embutida (aviso uma vez por processo).");
        }
        String action = evaluation.recommendedAction() == null ? "" : evaluation.recommendedAction();
        boolean replayed = Boolean.FALSE.equals(evaluation.firstAdmission());
        switch (action) {
            case "allow":
            case "shadow":
                if (replayed && !route.allowOperationReplay()) {
                    log.info("Sentomaru: " + operation + " repetiu um id de operação já admitido; não roda de novo.");
                    return Decision.refuse(409, ApiError.of("operation-replayed"), evaluation);
                }
                if ("shadow".equals(action)) {
                    log.info("Sentomaru shadow para " + operation + ": " + evaluation.policyStatus());
                }
                return Decision.proceed(Decision.Reason.VERIFIED, evaluation);
            case "challenge":
                return challenge(request, route, evaluation);
            default:
                // "deny" e qualquer ação desconhecida ou ausente: negado (falha fechada).
                List<String> reasons = evaluation.reasonCodes() == null ? List.of() : evaluation.reasonCodes();
                log.warn("Sentomaru negou " + operation + ". Motivo: " + String.join(",", reasons));
                String first = !reasons.isEmpty() && reasons.get(0) != null ? reasons.get(0) : "policy-denied";
                return Decision.refuse(403, ApiError.of(first), evaluation);
        }
    }

    private Decision refuseFailure(ClientResult<EvaluationResponse> r, String operation) {
        if (r.status() == 503 && config.failOpen()) {
            if (config.development()) {
                log.warn("Sentomaru indisponível; failOpen (development) deixa " + operation + " rodar sem verificação.");
                return Decision.proceed(Decision.Reason.FAIL_OPEN, null);
            }
            log.error("failOpen é ignorado fora de development; recusando " + operation + ".");
        }
        if (isCredentialCode(r.code())) {
            // Divergência deliberada do adaptador .NET (que repassa o 401/403): a credencial é DESTE backend, e um 401 que chega ao app pode
            // ser lido como "deslogar o usuário". Vira 503 integrity-unavailable com log de erro.
            log.error("Sentomaru recusou a credencial de workload deste backend (" + r.code() + "); " + operation + " responde 503.");
            return refusal(503, "integrity-unavailable");
        }
        int status = r.status() > 0 ? r.status() : 403;
        return Decision.refuse(status, new ApiError(r.code() == null ? "integrity-error" : r.code(), r.attestationReason(), null), null);
    }

    private static boolean isCredentialCode(String code) {
        return "workload-required".equals(code) || "workload-kind".equals(code) || "workload-scope".equals(code);
    }

    private Decision challenge(RequestView request, Route route, EvaluationResponse evaluation) {
        String operation = route.operation();
        // Um tipo que este adaptador não conhece segue cru e nunca chega ao gancho.
        String kind = ChallengeKinds.raw(evaluation.challengeKind());
        if (route.useChallengeHandler() && ChallengeKinds.STEP_UP.equals(kind) && stepUpProceeds(request, operation, evaluation)) {
            log.info("Sentomaru step_up para " + operation + ": o gancho do consumidor deixou seguir.");
            return Decision.proceed(Decision.Reason.STEP_UP_PROCEEDED, evaluation).withStepUpProceeded();
        }
        log.warn("Sentomaru exige desafio em " + operation + " (tipo " + (kind == null ? "nenhum" : kind) + ").");
        return Decision.refuse(401, new ApiError("challenge-required", null, kind), evaluation);
    }

    /**
     * Só {@code true} quando há gancho e ele responde PROCEED. Uma requisição com id de operação assinado nunca consulta o gancho: o
     * Sentomaru não admite um desafio, e nada manteria a operação com efeito único. Gancho que lança recusa.
     */
    private boolean stepUpProceeds(RequestView request, String operation, EvaluationResponse evaluation) {
        if (challengeHandler == null) {
            return false;
        }
        if (evaluation.operationId() != null) {
            log.warn("Sentomaru step_up para " + operation + " traz id de operação assinado; o gancho não é chamado.");
            return false;
        }
        try {
            List<String> reasons = evaluation.reasonCodes() == null ? List.of() : List.copyOf(evaluation.reasonCodes());
            return challengeHandler.handle(new ChallengeHandler.Context(operation, ChallengeKinds.STEP_UP, reasons, request))
                == ChallengeHandler.Decision.PROCEED;
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            log.warn("Sentomaru step_up: o gancho falhou em " + operation + ": " + e.getClass().getSimpleName() + "; recusando.");
            return false;
        }
    }

    /** Observe nunca bloqueia: avalia se há prova, só registra o veredito. */
    private EvaluationResponse observeOnly(RequestView request, Map<String, String> claims, Route route, boolean hasProof) {
        String operation = route.operation();
        if (!hasProof || client == null) {
            log.warn("Sentomaru Observe (sem proteção): " + operation + " rodou sem prova verificável.");
            return null;
        }
        CallerContext caller = callerFor(request, claims, operation);
        if (caller == null) {
            return null;
        }
        Evaluated result = evaluateGuarded(request, claims, route, caller);
        if (result.bodyLimit() || !result.result().ok()) {
            log.info("Sentomaru Observe (sem proteção): " + operation + " sem veredito ("
                + (result.bodyLimit() ? "body-limit" : result.result().code()) + ").");
            return null;
        }
        EvaluationResponse value = result.result().value();
        log.info("Sentomaru Observe (sem proteção): " + operation + " veredito " + value.recommendedAction() + ".");
        return value;
    }

    /**
     * O chamador da sessão do consumidor, ou {@code null} (log de erro, no máximo uma vez por minuto) quando não há: valor vazio ou um
     * marcador do resolvedor. Em development com {@code allowAnonymousContext}, vão os marcadores de desenvolvimento.
     */
    private CallerContext callerFor(RequestView request, Map<String, String> claims, String operation) {
        CallerContext caller = callerResolver.resolve(claims, request);
        if (caller != null && caller.usable()) {
            return caller;
        }
        if (config.development() && config.allowAnonymousContext()) {
            log.warn("Sentomaru: sem contexto de chamador em " + operation + "; allowAnonymousContext (development) usa placeholders.");
            String subject = caller == null || caller.subject() == null || caller.subject().isBlank() ? "development-anonymous" : caller.subject();
            String tenant = caller == null || caller.tenant() == null || caller.tenant().isBlank() ? "development-default" : caller.tenant();
            return new CallerContext(subject, tenant);
        }
        if (notices.missingCallerLogDue()) {
            log.error("Sentomaru: sem sujeito/tenant da sessão autenticada em " + operation + " (caller-context-missing; no máximo uma vez por minuto). "
                + "Autentique a rota ou configure um resolvedor de chamador que leia suas claims.");
        }
        return null;
    }

    private record Evaluated(ClientResult<EvaluationResponse> result, boolean bodyLimit) {
    }

    private Evaluated evaluateGuarded(RequestView request, Map<String, String> claims, Route route, CallerContext caller) {
        ForwardedMessage message;
        try {
            message = EnvelopeBuilder.build(request, config, route.publicBaseUrl());
        } catch (BodyTooLargeException e) {
            return new Evaluated(null, true);
        } catch (ForwardFormatException e) {
            // Sem @target-uri sob a base pública (ex.: "//host/x"): a requisição é malformada, não o Sentomaru fora do ar.
            return new Evaluated(ClientResult.failure(400, "forward-format"), false);
        } catch (RuntimeException e) {
            log.warn("Sentomaru: falha ao montar o envelope em " + route.operation() + ": " + e.getClass().getSimpleName() + ".");
            return new Evaluated(ClientResult.failure(503, "integrity-unavailable"), false);
        }
        try {
            String hash = TokenBinding.forClaims(config, claims);
            return new Evaluated(client.evaluate(new EvaluationRequest(route.operation(), message, caller, hash)), false);
        } catch (RuntimeException e) {
            log.warn("Sentomaru: a avaliação de " + route.operation() + " falhou: " + e.getClass().getSimpleName() + ".");
            return new Evaluated(ClientResult.failure(503, "integrity-unavailable"), false);
        }
    }

    private Decision record(String operation, Decision decision) {
        if (onDecision != null) {
            try {
                boolean proceeds = decision.proceeds();
                // Só rótulos fechados: nunca sujeito, tenant, token, caminho ou corpo.
                String code = proceeds ? null : DecisionEvent.closedCode(decision.error() == null ? null : decision.error().code());
                onDecision.accept(new DecisionEvent(operation, proceeds ? decision.reason().value() : "refused", decision.statusCode(), code));
            } catch (RuntimeException ignored) {
                // Métrica nunca muda a decisão.
            }
        }
        return decision;
    }

    private static Decision refusal(int status, String code) {
        return Decision.refuse(status, ApiError.of(code), null);
    }
}
