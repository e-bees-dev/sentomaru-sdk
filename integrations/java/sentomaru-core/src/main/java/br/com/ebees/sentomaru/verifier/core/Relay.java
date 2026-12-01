package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Rotas que o app chama no BACKEND DO CONSUMIDOR, que repassa ao Sentomaru (inscrição só por envelope; o app não fala com o Sentomaru).
 * Framework-neutro: cada método recebe a requisição neutra e devolve {@link RelayResponse}. Kill switch (503 {@code sentomaru-disabled})
 * e escopo (404 {@code sentomaru-env-unknown}) valem sem chamar o Sentomaru.
 *
 * <p>Mapa de erros (igual ao do .NET): 2xx devolve o valor tipado; 400/409/413/422/429 com o código (o problema é a requisição do app);
 * 401 só {@code proof-invalid}/{@code challenge-invalid}; 403 só as recusas de sessão; qualquer outro 4xx é credencial, escopo ou direito
 * DESTE backend (502 {@code sentomaru-integration-error}: nunca chega ao app, que pode ler um 401 como "deslogar"); 5xx ou Sentomaru
 * fora é 503 {@code sentomaru-unavailable}. O 429 leva o {@code Retry-After} do Sentomaru.
 */
public final class Relay {
    private static final Pattern CODE_SHAPE = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,63}$");
    // 403 que a requisição do app causou (e o app precisa ver).
    private static final Set<String> SESSION_REFUSALS = Set.of(
        "session-unavailable", "session-expired", "operation-context", "enrollment-context", "installation-suspended",
        // O escopo não liga a reatestação (padrão) ou a instalação é App Attest: o app precisa ver, não é problema do backend.
        "reattestation-disabled", "reattestation-unsupported");

    private final SentomaruConfig config;
    private final SentomaruClient client;
    private final CallerResolver callerResolver;
    private final CallerAuthorizer authorizer;
    private final SentomaruLogger log;

    /** Decide se o chamador da sessão pode pedir o desafio de inscrição (um tenant a que o usuário não pertence, por exemplo). */
    @FunctionalInterface
    public interface CallerAuthorizer {
        /** @return {@code null} para seguir; uma resposta para recusar. */
        RelayResponse authorize(CallerContext caller, RequestView request);
    }

    /**
     * @param authorizer {@code null}: o desafio é recusado com 503 (falha fechada). Rotas de inscrição e renovação não precisam dele: o
     *                   envelope assinado é a autorização.
     */
    public Relay(SentomaruConfig config, SentomaruClient client, CallerResolver callerResolver, CallerAuthorizer authorizer) {
        this.config = config;
        this.client = client;
        this.callerResolver = callerResolver == null ? CallerResolver.fromClaims(config) : callerResolver;
        this.authorizer = authorizer;
        this.log = config.logger();
    }

    /**
     * Desafio de inscrição para o chamador da sessão do consumidor. 401 sem sessão; 403 {@code caller-context-missing} sem chamador
     * utilizável.
     *
     * @param claims {@code null} quando não há sessão autenticada
     */
    public RelayResponse issueChallenge(RequestView request, String env, Map<String, String> claims) {
        RelayResponse refused = gate(env);
        if (refused != null) {
            return refused;
        }
        if (claims == null) {
            return RelayResponse.of(401, ApiError.of("authentication-required"));
        }
        CallerContext caller = callerResolver.resolve(claims, request);
        if (caller == null || !caller.usable()) {
            log.error("Sentomaru: sem sujeito/tenant da sessão autenticada para o desafio (caller-context-missing).");
            return RelayResponse.of(403, ApiError.of("caller-context-missing"));
        }
        if (authorizer == null) {
            log.error("Sentomaru: o autorizador do chamador não está configurado; o desafio é recusado.");
            return RelayResponse.of(503, ApiError.of("integrity-unavailable"));
        }
        RelayResponse denied = authorizer.authorize(caller, request);
        if (denied != null) {
            return denied;
        }
        return answer(client.issueChallenge(new Enrollment.ChallengeRequest(caller.subject(), caller.tenant(), publicKeyPem(request))),
            "o desafio", 201);
    }

    public RelayResponse completeEnrollment(RequestView request, String env) {
        return forward(request, env, "a inscrição", 201, envelope -> client.completeEnrollment(envelope));
    }

    public RelayResponse renewSession(RequestView request, String env) {
        return forward(request, env, "a renovação de sessão", 200, envelope -> client.renewSession(envelope));
    }

    /** Passo 1 da reatestação (D-12b): repassa o envelope assinado pelo app, 201 com o desafio. */
    public RelayResponse issueReattestationChallenge(RequestView request, String env) {
        return forward(request, env, "o desafio de reatestação", 201, envelope -> client.issueReattestationChallenge(envelope));
    }

    /** Passo 2 da reatestação: repassa o envelope assinado pelo app, 200 com o registro (consultivo, nunca uma autorização). */
    public RelayResponse reattest(RequestView request, String env) {
        return forward(request, env, "a reatestação", 200, envelope -> client.reattest(envelope));
    }

    private <T> RelayResponse forward(RequestView request, String env, String what, int successStatus,
                                      Function<Enrollment.Envelope, ClientResult<T>> call) {
        RelayResponse refused = gate(env);
        if (refused != null) {
            return refused;
        }
        ForwardedMessage message;
        try {
            message = EnvelopeBuilder.build(request, config, null);
        } catch (BodyTooLargeException e) {
            return RelayResponse.of(413, ApiError.of("body-limit"));
        } catch (ForwardFormatException e) {
            log.warn("Sentomaru: a requisição do app não pôde ser repassada (malformada).");
            return RelayResponse.of(400, ApiError.of("forward-format"));
        }
        return answer(call.apply(new Enrollment.Envelope(message)), what, successStatus);
    }

    private RelayResponse gate(String env) {
        if (!config.enabled()) {
            return RelayResponse.of(503, ApiError.of("sentomaru-disabled"));
        }
        if (env != null && !env.equals(config.env())) {
            return RelayResponse.of(404, ApiError.of("sentomaru-env-unknown"));
        }
        return null;
    }

    private static String publicKeyPem(RequestView request) {
        byte[] body = request.body();
        if (request.bodyTooLarge() || body == null || body.length == 0 || body.length > EnvelopeBuilder.MAX_BODY_BYTES) {
            return null;
        }
        try {
            JsonNode node = HttpSentomaruClient.JSON.readTree(new String(body, StandardCharsets.UTF_8));
            return node != null && node.isObject() && node.hasNonNull("publicKeyPem") && node.get("publicKeyPem").isTextual()
                ? node.get("publicKeyPem").asText() : null;
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            return null; // corpo sem JSON: desafio sem chave pública
        }
    }

    <T> RelayResponse answer(ClientResult<T> result, String what, int successStatus) {
        if (result.ok()) {
            int status = result.status() >= 200 && result.status() < 300 ? result.status() : successStatus;
            return new RelayResponse(status, result.value(), Map.of());
        }
        int status = result.status();
        // Nunca ecoa texto livre.
        String code = result.code() != null && CODE_SHAPE.matcher(result.code()).matches() ? result.code() : "integrity-error";
        boolean forApp = status == 400 || status == 409 || status == 413 || status == 422 || status == 429
            || (status == 401 && ("proof-invalid".equals(code) || "challenge-invalid".equals(code)))
            || (status == 403 && SESSION_REFUSALS.contains(code))
            // A reatestação não consumiu o desafio: o app pode tentar uma vez mais (como no .NET, vale para qualquer rota repassada).
            || (status == 503 && "verifier-unavailable".equals(code));
        if (forApp) {
            String reason = result.attestationReason() != null && CODE_SHAPE.matcher(result.attestationReason()).matches()
                ? result.attestationReason() : null;
            log.warn("Sentomaru recusou " + what + ": Status=" + status + ", Code=" + code + ", AttestationReason=" + (reason == null ? "-" : reason));
            Map<String, String> headers = result.retryAfterSeconds() == null ? Map.of() : Map.of("Retry-After", String.valueOf(result.retryAfterSeconds()));
            return new RelayResponse(status, new ApiError(code, reason, null), headers);
        }
        if (status >= 400 && status < 500) {
            log.error("Sentomaru recusou este backend em " + what + " (credencial, escopo ou direito): Status=" + status + ", Code=" + code);
            return RelayResponse.of(502, ApiError.of("sentomaru-integration-error"));
        }
        log.warn("Sentomaru indisponível em " + what + ": Status=" + status + ", Code=" + code);
        return RelayResponse.of(503, ApiError.of("sentomaru-unavailable"));
    }
}
