package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Chamadas HTTP do Shield Web ({@code web/*}) e a avaliação de Fraud do login web, sobre {@code java.net.http}. Redirecionamentos são
 * recusados (o token de workload nunca segue um {@code Location}), toda chamada tem prazo e nenhuma lança por falha de rede: o resultado
 * vem com {@code status} 0. Mesmas rotas dos clientes .NET e Node. As respostas são entregues como vieram; o Shield Web é consultivo.
 */
public final class HttpWebShieldClient {
    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;

    /** {@code status} 0 quando não houve resposta; {@code data} é {@code null} se o corpo não é JSON. */
    public record WebResponse(int status, JsonNode data) {
        public boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    /**
     * W-B02 (presença e DBSC): {@code status} 0 sem resposta; 400 {@code web-presence-format} quando o corpo estava fora do formato e nada foi
     * enviado; 502 {@code invalid-response} quando a resposta 2xx não segue o contrato. {@code code}/{@code reason} vêm do corpo de erro do servidor.
     */
    public record WebCallResult(int status, JsonNode data, String code, String reason) {
        public boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    /** {@code requiresStepUp} e {@code failClosedTriggered} seguem a resiliência por operação ({@code fail-closed} ou o padrão aberto). */
    public record WebPolicyOutcome(String outcome, int status, boolean requiresStepUp, boolean failClosedTriggered, JsonNode response) {
    }

    private final String base;
    private final String workloadToken;
    private final boolean acceptEnforce;
    private final Map<String, String> operationResilience;
    private final Duration timeout;
    private final HttpClient http;

    public HttpWebShieldClient(URI baseAddress, String org, String app, String env, String workloadToken, boolean acceptEnforce,
                               Map<String, String> operationResilience, Duration timeout) {
        if (baseAddress == null || blank(org) || blank(app) || blank(env) || blank(workloadToken)) {
            throw new IllegalArgumentException("baseAddress, org, app, env and workloadToken are required");
        }
        this.base = baseAddress.toString().replaceAll("/+$", "") + "/v1/" + segment(org) + "/" + segment(app) + "/" + segment(env);
        this.workloadToken = workloadToken;
        this.acceptEnforce = acceptEnforce;
        this.operationResilience = operationResilience == null ? Map.of() : Map.copyOf(operationResilience);
        this.timeout = timeout == null || timeout.isNegative() || timeout.isZero() ? Duration.ofSeconds(3) : timeout;
        this.http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(this.timeout).build();
    }

    public WebResponse relayCspReport(byte[] rawReport, String contentType) {
        return send("POST", "/web/csp-reports", rawReport, blank(contentType) ? "application/csp-report" : contentType, false);
    }

    public WebPolicyOutcome evaluateWebPolicy(String operation, Object signals) {
        return evaluateWebPolicy(operation, signals, null);
    }

    /**
     * #626: com o membro {@code presence} (de {@link WebPresence#buildAssertion}) a chamada vai como contrato v2 ({@code Sentomaru-Web-Contract: 2}),
     * o único que o carrega.
     */
    public WebPolicyOutcome evaluateWebPolicy(String operation, Object signals, WebPresence.Assertion presence) {
        boolean failClosed = WebShieldSupport.isFailClosed(operationResilience, operation);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("operation", operation);
        body.put("signals", signals);
        if (presence != null) {
            body.put("presence", presence);
        }
        boolean contractV2 = acceptEnforce || presence != null;
        WebResponse r = postJson("/web/evaluations", body, contractV2);
        if (!r.ok() || r.data() == null) {
            return new WebPolicyOutcome(r.status() > 0 ? "http_error" : "error", r.status(), failClosed, failClosed, null);
        }
        // Mesma regra do Sentomaru.AspNetCore (contracts/web/web-evaluation-v2.md): a forma consultiva (shadow) vale sempre; a imposta (advisory false,
        // mode enforce, desafio step_up) só para a chamada que pediu a v2. Outro 2xx não é deste contrato e não é repassado.
        boolean enforced = isEnforcedAnswer(r.data());
        if (!(isAdvisoryAnswer(r.data()) || (contractV2 && enforced))) {
            return new WebPolicyOutcome("invalid_response", 502, failClosed, failClosed, null);
        }
        return new WebPolicyOutcome(enforced ? "enforced" : "200", r.status(), enforced, false, r.data());
    }

    /** A resposta v1: {@code advisory: true}, {@code mode: "shadow"} e uma recomendação. */
    public static boolean isAdvisoryAnswer(JsonNode d) {
        return d != null && d.path("advisory").isBoolean() && d.path("advisory").booleanValue() && "shadow".equals(d.path("mode").textValue())
            && d.path("recommendation").isTextual() && !d.path("recommendation").textValue().isEmpty();
    }

    /** A resposta v2 imposta (o {@code IsEnforced} do .NET): advisory false, mode enforce, recommendation challenge, challengeKind step_up. */
    public static boolean isEnforcedAnswer(JsonNode d) {
        return d != null && d.path("advisory").isBoolean() && !d.path("advisory").booleanValue() && "enforce".equals(d.path("mode").textValue())
            && "challenge".equals(d.path("recommendation").textValue()) && "step_up".equals(d.path("challengeKind").textValue());
    }

    public WebResponse registerWebSessionKey(Object payload) {
        return postJson("/web/session-keys", payload, false);
    }

    public WebResponse deleteWebSessionKey(String sessionRef) {
        if (blank(sessionRef) || sessionRef.equals(".") || sessionRef.equals("..")) {
            throw new IllegalArgumentException("sessionRef is required");
        }
        return send("DELETE", "/web/session-keys/" + segment(sessionRef), null, null, false);
    }

    public WebResponse issueWebSessionNonce(String sessionRef) {
        return postJson("/web/session-nonces", Map.of("sessionRef", sessionRef), false);
    }

    public WebResponse checkWebSessionProof(Object payload) {
        return postJson("/web/session-proofs", payload, false);
    }

    public WebResponse reportWebLoginFraud(String subjectId, String subjectLabel, String operation, String tenantId, String browserClass) {
        return reportWebLoginFraud(subjectId, subjectLabel, operation, tenantId, browserClass, null, null);
    }

    /**
     * #608 (porte #635): also the challenge result and the Anti-ATO members of Fraud contract v1.2, merged into {@code webSignals}; the
     * members pass through {@link WebAntiAto#webSignals(Map)}, so a null or non-boolean member is never sent.
     */
    public WebResponse reportWebLoginFraud(String subjectId, String subjectLabel, String operation, String tenantId, String browserClass,
                                           String challengeResult, Map<String, ?> antiAtoSignals) {
        return reportWebLoginFraud(subjectId, subjectLabel, operation, tenantId, browserClass, challengeResult, antiAtoSignals, null);
    }

    /** W-B04 (contrato Fraud v1.3): também os dois sinais DBSC de uma resposta de {@code web/dbsc/refreshes}; UNKNOWN ou ausente fica de fora. */
    public WebResponse reportWebLoginFraud(String subjectId, String subjectLabel, String operation, String tenantId, String browserClass,
                                           String challengeResult, Map<String, ?> antiAtoSignals, JsonNode dbscRefresh) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("deviceId", WebShieldSupport.webDeviceId(tenantId, subjectId, browserClass));
        body.put("subjectId", subjectId);
        body.put("context", Map.of("platform", "web", "operation", operation));
        if (!blank(subjectLabel)) {
            body.put("subjectLabel", subjectLabel.trim());
        }
        Map<String, Object> webSignals = new LinkedHashMap<>();
        if (!blank(challengeResult)) {
            webSignals.put("challengeResult", challengeResult);
        }
        Map<String, Object> antiAto = WebAntiAto.webSignals(antiAtoSignals);
        if (antiAto != null) {
            webSignals.putAll(antiAto);
        }
        Map<String, Object> dbsc = WebPresence.dbscWebSignals(dbscRefresh);
        if (dbsc != null) {
            webSignals.putAll(dbsc);
        }
        if (!webSignals.isEmpty()) {
            body.put("webSignals", webSignals);
        }
        return postJson("/fraud/evaluate", body, false);
    }

    // ---- Presença transacional (#626, contracts/web/web-presence-v1.md seção 5). Desligada no servidor até SENTOMARU_WEB_PRESENCE_ENABLED (404 web-presence-off).

    /** {@code POST web/presence-credentials/challenges}: o desafio de registro (32 bytes) para {@code navigator.credentials.create}. */
    public WebCallResult createPresenceRegistrationChallenge(String subjectRef) {
        if (!WebPresence.isValidRef(subjectRef)) {
            return refusedFormat();
        }
        return call("POST", "/web/presence-credentials/challenges", Map.of("subjectRef", subjectRef),
            d -> WebPresence.canonicalBase64Url(text(d, "challenge"), 32) && d.path("expiresInSeconds").asInt(0) > 0);
    }

    /** {@code POST web/presence-credentials}: "registered" ou "same"; cerimônia recusada é 422 com o slug do servidor em {@code reason}. */
    public WebCallResult registerPresenceCredential(WebPresence.Registration request) {
        if (!WebPresence.validRegistration(request)) {
            return refusedFormat();
        }
        WebCallResult r = call("POST", "/web/presence-credentials", request,
            d -> "registered".equals(text(d, "outcome")) || "same".equals(text(d, "outcome")));
        if (r.status() == 422 && r.code() == null) {
            return new WebCallResult(422, r.data(), "web-presence-registration-refused", r.reason());
        }
        return r;
    }

    /** {@code POST web/presence-credentials/status}: quantas credenciais ativas a conta tem e quando uma foi usada por último. */
    public WebCallResult getPresenceCredentialStatus(String subjectRef) {
        if (!WebPresence.isValidRef(subjectRef)) {
            return refusedFormat();
        }
        return call("POST", "/web/presence-credentials/status", Map.of("subjectRef", subjectRef),
            d -> d.path("registered").isInt() && d.path("registered").intValue() >= 0);
    }

    /** {@code DELETE web/presence-credentials/{subjectRef}}: {@code data.deleted} é quantas foram revogadas. */
    public WebCallResult revokePresenceCredentials(String subjectRef) {
        if (!WebPresence.isValidRef(subjectRef)) {
            return refusedFormat();
        }
        return call("DELETE", "/web/presence-credentials/" + segment(subjectRef), null,
            d -> d.path("deleted").isInt() && d.path("deleted").intValue() >= 0);
    }

    /** {@code POST web/presence-challenges}: desafio (32 bytes) e nonce (16 bytes) amarrados a esta operação e a este resumo do pedido. */
    public WebCallResult createPresenceChallenge(String subjectRef, String operation, String operationId, String payloadDigest) {
        if (!WebPresence.isValidRef(subjectRef) || !WebPresence.isValidOperation(operation) || !WebPresence.isValidRef(operationId)
            || !WebPresence.canonicalBase64Url(payloadDigest, 32)) {
            return refusedFormat();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("subjectRef", subjectRef);
        body.put("operation", operation);
        body.put("operationId", operationId);
        body.put("payloadDigest", payloadDigest);
        return call("POST", "/web/presence-challenges", body, d -> WebPresence.canonicalBase64Url(text(d, "challenge"), 32)
            && WebPresence.canonicalBase64Url(text(d, "nonce"), 16) && d.path("expiresInSeconds").asInt(0) > 0);
    }

    // ---- DBSC (#603/#631, contracts/web/web-dbsc-v1.md). Consultivo: nenhuma destas respostas é decisão.

    /** {@code POST web/dbsc/challenges}: desafio de uso único para o cabeçalho Secure-Session-Registration ou Secure-Session-Challenge. */
    public WebCallResult issueDbscChallenge(String sessionRef) {
        requireNonBlank(sessionRef, "sessionRef");
        return call("POST", "/web/dbsc/challenges", Map.of("sessionRef", sessionRef),
            d -> d.path("advisory").asBoolean(false) && !blank(text(d, "challenge")) && !blank(text(d, "expiresAt")));
    }

    /** {@code POST web/dbsc/registrations}: o JWT de registro e a URL em que o backend o recebeu. "registered", "same" ou "refused". */
    public WebCallResult registerDbscSession(String sessionRef, String jwt, String audience) {
        requireNonBlank(sessionRef, "sessionRef");
        requireNonBlank(jwt, "jwt");
        requireNonBlank(audience, "audience");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sessionRef", sessionRef);
        body.put("jwt", jwt);
        body.put("audience", audience);
        return call("POST", "/web/dbsc/registrations", body,
            d -> d.path("advisory").asBoolean(false) && List.of("registered", "same", "refused").contains(text(d, "state")));
    }

    /** {@code DELETE web/dbsc/sessions/{sessionRef}}. */
    public WebCallResult deleteDbscSession(String sessionRef) {
        if (blank(sessionRef) || sessionRef.equals(".") || sessionRef.equals("..")) {
            throw new IllegalArgumentException("sessionRef is required");
        }
        return call("DELETE", "/web/dbsc/sessions/" + segment(sessionRef), null, null);
    }

    /**
     * {@code POST web/dbsc/refreshes}: o JWT de renovação. {@code networkChanged} é só a comparação do próprio backend do endereço ou ASN deste pedido
     * com o da sessão (nunca o endereço); {@code null} fica de fora. Os sinais da resposta vão para {@link WebPresence#dbscWebSignals}.
     */
    public WebCallResult refreshDbscSession(String sessionRef, String jwt, String audience, Boolean networkChanged) {
        requireNonBlank(sessionRef, "sessionRef");
        requireNonBlank(jwt, "jwt");
        requireNonBlank(audience, "audience");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sessionRef", sessionRef);
        body.put("jwt", jwt);
        body.put("audience", audience);
        if (networkChanged != null) {
            body.put("networkChanged", networkChanged);
        }
        return call("POST", "/web/dbsc/refreshes", body,
            d -> d.path("advisory").asBoolean(false) && ("verified".equals(text(d, "state")) || "refused".equals(text(d, "state"))));
    }

    private static WebCallResult refusedFormat() {
        return new WebCallResult(400, null, "web-presence-format", null);
    }

    private WebCallResult call(String method, String path, Object payload, Predicate<JsonNode> valid) {
        byte[] bytes;
        try {
            bytes = payload == null ? null : HttpSentomaruClient.JSON.writeValueAsBytes(payload);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("payload is not serializable", e);
        }
        WebResponse r = send(method, path, bytes, payload == null ? null : "application/json", false);
        if (r.status() == 0) {
            return new WebCallResult(0, null, null, null);
        }
        if (r.ok()) {
            if (valid != null && (r.data() == null || !r.data().isObject() || !valid.test(r.data()))) {
                return new WebCallResult(502, null, "invalid-response", null);
            }
            return new WebCallResult(r.status(), r.data(), null, null);
        }
        String code = r.data() == null ? null : text(r.data(), "code");
        if (code == null && r.data() != null) {
            code = text(r.data(), "error");
        }
        return new WebCallResult(r.status(), r.data(), code, r.data() == null ? null : text(r.data(), "reason"));
    }

    private static String text(JsonNode node, String name) {
        JsonNode v = node.get(name);
        return v != null && v.isTextual() ? v.textValue() : null;
    }

    private static void requireNonBlank(String value, String name) {
        if (blank(value)) {
            throw new IllegalArgumentException(name + " is required");
        }
    }

    private WebResponse postJson(String path, Object payload, boolean contractV2) {
        try {
            return send("POST", path, HttpSentomaruClient.JSON.writeValueAsBytes(payload), "application/json", contractV2);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("payload is not serializable", e);
        }
    }

    private WebResponse send(String method, String path, byte[] body, String contentType, boolean contractV2) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(base + path))
            .timeout(timeout)
            .header("Authorization", "Bearer " + workloadToken)
            .header("Accept", "application/json")
            .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        if (contentType != null) {
            builder.header("Content-Type", contentType);
        }
        if (contractV2) {
            builder.header("Sentomaru-Web-Contract", "2");
        }
        try {
            HttpResponse<InputStream> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = response.body()) {
                byte[] bytes = in.readNBytes(MAX_RESPONSE_BYTES + 1);
                JsonNode data = null;
                if (bytes.length > 0 && bytes.length <= MAX_RESPONSE_BYTES) {
                    try {
                        data = HttpSentomaruClient.JSON.readTree(new String(bytes, StandardCharsets.UTF_8));
                    } catch (JsonProcessingException e) {
                        data = null;
                    }
                }
                return new WebResponse(response.statusCode(), data);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new WebResponse(0, null);
        } catch (IOException e) {
            return new WebResponse(0, null);
        }
    }

    private static String segment(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
