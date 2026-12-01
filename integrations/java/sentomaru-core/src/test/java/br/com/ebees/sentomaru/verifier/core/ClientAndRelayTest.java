package br.com.ebees.sentomaru.verifier.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import br.com.ebees.sentomaru.verifier.core.Support.FakeRequest;
import br.com.ebees.sentomaru.verifier.core.Support.RecordingLogger;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** O cliente HTTP contra um servidor de verdade (JDK), e o mapa de erros do repasse. */
class ClientAndRelayTest {
    private static final String TOKEN = "synthetic-workload-token-for-tests";
    private static final String UUID1 = "6f1c2d3e-0000-4000-8000-000000000001";
    private static final String UUID2 = "6f1c2d3e-0000-4000-8000-000000000002";
    private static final String UUID3 = "6f1c2d3e-0000-4000-8000-000000000003";

    private HttpServer server;
    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private volatile Function<Seen, Reply> handler = s -> new Reply(200, "{}", Map.of(), 0);
    private RecordingLogger logger;

    record Seen(String method, String path, String authorization, String contentType, String body) {
    }

    record Reply(int status, String body, Map<String, String> headers, long delayMs) {
    }

    @BeforeEach
    void start() throws IOException {
        logger = new RecordingLogger();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            Seen s = new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                exchange.getRequestHeaders().getFirst("Authorization"), exchange.getRequestHeaders().getFirst("Content-Type"),
                new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            seen.add(s);
            Reply r = handler.apply(s);
            try {
                if (r.delayMs() > 0) {
                    Thread.sleep(r.delayMs());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            r.headers().forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
            byte[] bytes = r.body().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(r.status(), bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private SentomaruConfig config(long timeoutMs) {
        // development: a base de teste é http://127.0.0.1; produção exige https.
        return SentomaruConfig.builder().environment("development").baseAddress("http://127.0.0.1:" + server.getAddress().getPort())
            .org("org-a").app("app-a").env("hml").workloadToken(TOKEN).timeoutMs(timeoutMs).enrollmentTimeoutMs(timeoutMs)
            .logger(logger).build();
    }

    private static EvaluationRequest evalRequest() {
        return new EvaluationRequest("submit", new ForwardedMessage("POST", "https://consumer.example/a", Map.of(), ""),
            new CallerContext("user-1", "tenant-1"), null);
    }

    @Test
    void releaseIsABodylessScopedPostAndRefusesAnythingButUuidAndOperationId() {
        handler = s -> new Reply(204, "", Map.of(), 0);
        HttpSentomaruClient client = new HttpSentomaruClient(config(2000));
        ClientResult<Boolean> r = client.releaseOperation(UUID1, "op-0123456789abcdef");
        assertTrue(r.ok());
        assertEquals(204, r.status());
        Seen s = seen.get(0);
        assertEquals("POST", s.method());
        assertEquals("/v1/org-a/app-a/hml/installations/" + UUID1 + "/operations/op-0123456789abcdef/release", s.path());
        assertEquals("Bearer " + TOKEN, s.authorization());
        assertEquals("", s.body());
        assertEquals(null, s.contentType());
        int before = seen.size();
        for (String bad : new String[] {"../x", "short", "op 0123456789abcdef", "a".repeat(65), "", null, "op-0123456789abcde/"}) {
            assertEquals(400, client.releaseOperation(UUID1, bad).status(), String.valueOf(bad));
        }
        assertEquals(400, client.releaseOperation("not-a-uuid", "op-0123456789abcdef").status());
        assertEquals(400, client.releaseOperation(null, "op-0123456789abcdef").status());
        assertEquals(before, seen.size(), "id fora do formato nunca chega à rede");
    }

    @Test
    void releaseFailuresAreTypedNeverThrown() {
        handler = s -> new Reply(500, "{\"code\":\"internal-error\"}", Map.of(), 0);
        ClientResult<Boolean> r = new HttpSentomaruClient(config(2000)).releaseOperation(UUID1, "op-0123456789abcdef");
        assertFalse(r.ok());
        assertEquals(500, r.status());
        server.stop(0);
        assertEquals(503, new HttpSentomaruClient(config(500)).releaseOperation(UUID1, "op-0123456789abcdef").status());
    }

    @Test
    void operationReleaseDecisionMatrix() {
        EvaluationResponse first = verdict(Boolean.TRUE, "op-0123456789abcdef");
        Decision verified = Decision.proceed(Decision.Reason.VERIFIED, first);
        assertTrue(OperationRelease.shouldRelease(verified, 500, false));
        assertTrue(OperationRelease.shouldRelease(verified, 599, false));
        assertTrue(OperationRelease.shouldRelease(verified, 200, true), "exceção não tratada");
        for (int code : new int[] {200, 204, 302, 400, 404, 409, 422, 499}) {
            assertFalse(OperationRelease.shouldRelease(verified, code, false), String.valueOf(code));
        }
        assertFalse(OperationRelease.shouldRelease(Decision.proceed(Decision.Reason.VERIFIED, verdict(Boolean.FALSE, "op-0123456789abcdef")), 500, true));
        assertFalse(OperationRelease.shouldRelease(Decision.proceed(Decision.Reason.VERIFIED, verdict(null, "op-0123456789abcdef")), 500, true));
        assertFalse(OperationRelease.shouldRelease(Decision.proceed(Decision.Reason.VERIFIED, verdict(Boolean.TRUE, null)), 500, true));
        assertFalse(OperationRelease.shouldRelease(Decision.proceed(Decision.Reason.OBSERVE, first), 500, true));
        assertFalse(OperationRelease.shouldRelease(Decision.proceed(Decision.Reason.STEP_UP_PROCEEDED, first), 500, true));
        assertFalse(OperationRelease.shouldRelease(null, 500, true));
    }

    private static EvaluationResponse verdict(Boolean firstAdmission, String operationId) {
        try {
            String json = "{\"proofStatus\":\"valid\",\"policyStatus\":\"ok\",\"recommendedAction\":\"allow\",\"installationId\":\"" + UUID1 + "\""
                + (operationId == null ? "" : ",\"operationId\":\"" + operationId + "\"")
                + (firstAdmission == null ? "" : ",\"firstAdmission\":" + firstAdmission) + "}";
            return Support.JSON.readValue(json, EvaluationResponse.class);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void evaluateSendsScopedPathBearerAndJson() throws Exception {
        handler = s -> new Reply(200, "{\"proofStatus\":\"valid\",\"policyStatus\":\"ok\",\"recommendedAction\":\"allow\",\"unknownField\":1}",
            Map.of(), 0);
        ClientResult<EvaluationResponse> r = new HttpSentomaruClient(config(2000)).evaluate(evalRequest());
        assertTrue(r.ok());
        assertEquals("allow", r.value().recommendedAction());
        Seen s = seen.get(0);
        assertEquals("POST", s.method());
        assertEquals("/v1/org-a/app-a/hml/evaluations", s.path());
        assertEquals("Bearer " + TOKEN, s.authorization());
        assertEquals("application/json", s.contentType());
        JsonNode body = Support.JSON.readTree(s.body());
        assertEquals("submit", body.get("operation").asText());
        assertEquals("user-1", body.get("context").get("subject").asText());
        assertFalse(body.has("externalTokenBindingHash"), "omitido quando nulo");
        assertFalse(logger.all().contains(TOKEN));
    }

    @Test
    void errorCodesAndStatusFallbacks() {
        handler = s -> new Reply(422, "{\"code\":\"hardware-not-proven\",\"attestationReason\":\"aaguid_mismatch\"}", Map.of(), 0);
        ClientResult<EvaluationResponse> r = new HttpSentomaruClient(config(2000)).evaluate(evalRequest());
        assertFalse(r.ok());
        assertEquals(422, r.status());
        assertEquals("hardware-not-proven", r.code());
        assertEquals("aaguid_mismatch", r.attestationReason());

        for (Object[] c : new Object[][] {{400, "request-format"}, {401, "workload-required"}, {403, "workload-scope"}, {404, "route-format"},
            {409, "replay"}, {429, "rate-limited"}, {503, "store-unavailable"}, {500, "internal-error"}, {418, "internal-error"}}) {
            handler = s -> new Reply((Integer) c[0], "not json", Map.of(), 0);
            ClientResult<EvaluationResponse> x = new HttpSentomaruClient(config(2000)).evaluate(evalRequest());
            assertEquals(c[1], x.code(), "status " + c[0]);
            assertEquals(c[0], x.status());
        }
    }

    @Test
    void evaluateWithMissingFieldsIsInternalError() {
        handler = s -> new Reply(200, "{\"proofStatus\":\"valid\"}", Map.of(), 0);
        ClientResult<EvaluationResponse> r = new HttpSentomaruClient(config(2000)).evaluate(evalRequest());
        assertFalse(r.ok());
        assertEquals(500, r.status());
        assertEquals("internal-error", r.code());
    }

    @Test
    void timeoutIsAnOutageNeverAnAllow() {
        handler = s -> new Reply(200, "{}", Map.of(), 1500);
        long t0 = System.nanoTime();
        ClientResult<EvaluationResponse> r = new HttpSentomaruClient(config(200)).evaluate(evalRequest());
        assertTrue((System.nanoTime() - t0) / 1_000_000 < 1400, "o prazo corta a chamada");
        assertFalse(r.ok());
        assertEquals(503, r.status());
        assertEquals("store-unavailable", r.code());
    }

    @Test
    void connectionRefusedIsAnOutage() {
        SentomaruConfig cfg = config(500);
        server.stop(0);
        ClientResult<EvaluationResponse> r = new HttpSentomaruClient(cfg).evaluate(evalRequest());
        assertEquals(503, r.status());
    }

    @Test
    void redirectIsRefusedAndTheTokenNeverFollowsIt() {
        handler = s -> new Reply(302, "", Map.of("Location", "http://127.0.0.1:1/steal"), 0);
        ClientResult<EvaluationResponse> r = new HttpSentomaruClient(config(2000)).evaluate(evalRequest());
        assertFalse(r.ok());
        assertEquals(302, r.status());
        assertEquals(1, seen.size());
    }

    @Test
    void tooLargeResponseIsAnOutage() {
        handler = s -> new Reply(200, "x".repeat(1024 * 1024 + 10), Map.of(), 0);
        assertEquals(503, new HttpSentomaruClient(config(2000)).evaluate(evalRequest()).status());
    }

    @Test
    void retryAfterParsing() {
        ZonedDateTime now = ZonedDateTime.parse("2026-11-18T12:00:00Z");
        assertEquals(30, HttpSentomaruClient.parseRetryAfter("30", now));
        assertEquals(1, HttpSentomaruClient.parseRetryAfter("0", now));
        assertEquals(86_400, HttpSentomaruClient.parseRetryAfter("999999", now));
        assertEquals(60, HttpSentomaruClient.parseRetryAfter("Wed, 18 Nov 2026 12:01:00 GMT", now));
        assertNull(HttpSentomaruClient.parseRetryAfter("Wed, 18 Nov 2026 11:00:00 GMT", now));
        assertNull(HttpSentomaruClient.parseRetryAfter("soon", now));
        assertNull(HttpSentomaruClient.parseRetryAfter(null, now));
    }

    // ---- repasse ----

    private Relay relay(SentomaruConfig cfg, Relay.CallerAuthorizer authorizer) {
        return new Relay(cfg, new HttpSentomaruClient(cfg), null, authorizer);
    }

    private SentomaruConfig relayConfig() {
        return SentomaruConfig.builder().environment("development").baseAddress("http://127.0.0.1:" + server.getAddress().getPort())
            .publicBaseUrl("https://consumer.example").org("org-a").app("app-a").env("hml").workloadToken(TOKEN).logger(logger).build();
    }

    private static FakeRequest appRequest(String path, String body) {
        FakeRequest r = FakeRequest.neutral("both", 0);
        r.rawTarget = path;
        r.body = body.getBytes(StandardCharsets.UTF_8);
        return r;
    }

    @Test
    void enrollmentForwardsTheEnvelopeAndReturnsTheTypedValue() throws Exception {
        handler = s -> new Reply(201, "{\"installationId\":\"" + UUID1 + "\",\"sessionId\":\"" + UUID2 + "\",\"keyId\":\"" + UUID3
            + "\",\"hardwareStatus\":\"proven\",\"attestationStatus\":\"verified\",\"extra\":\"dropped\"}", Map.of(), 0);
        RelayResponse r = relay(relayConfig(), null).completeEnrollment(appRequest("/v1/org-a/app-a/hml/installations", "{\"a\":1}"), "hml");
        assertEquals(201, r.status());
        assertEquals(UUID1, ((Enrollment.EnrollmentResponse) r.body()).installationId());
        Seen s = seen.get(0);
        assertEquals("/v1/org-a/app-a/hml/installations", s.path());
        JsonNode sent = Support.JSON.readTree(s.body());
        assertEquals("https://consumer.example/v1/org-a/app-a/hml/installations", sent.get("request").get("uri").asText());
        assertEquals(Base64Of("{\"a\":1}"), sent.get("request").get("body").asText());
        assertFalse(s.body().contains(Support.SECRET_BEARER));
        assertFalse(Support.JSON.writeValueAsString(r.body()).contains("dropped"), "campo que o DTO não tem é descartado, como no .NET");
    }

    private static String Base64Of(String text) {
        return java.util.Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void renewalAndInvalidUpstreamShape() {
        handler = s -> new Reply(200, "{\"installationId\":\"" + UUID1 + "\",\"keyId\":\"" + UUID2 + "\",\"sessionId\":\"" + UUID3
            + "\",\"expiresAt\":\"2026-11-18T13:00:00Z\",\"ttlSeconds\":600,\"chainExpiresAt\":\"2026-11-19T13:00:00Z\"}", Map.of(), 0);
        RelayResponse ok = relay(relayConfig(), null).renewSession(appRequest("/v1/org-a/app-a/hml/sessions", "{}"), null);
        assertEquals(200, ok.status());
        handler = s -> new Reply(200, "{\"installationId\":\"" + UUID1 + "\",\"keyId\":\"" + UUID2 + "\",\"sessionId\":\"" + UUID3 + "\",\"ttlSeconds\":0}",
            Map.of(), 0);
        RelayResponse bad = relay(relayConfig(), null).renewSession(appRequest("/v1/org-a/app-a/hml/sessions", "{}"), null);
        assertEquals(503, bad.status(), "502 invalid-response do cliente é falha do upstream: 5xx vira 503 sentomaru-unavailable");
        assertEquals("sentomaru-unavailable", ((ApiError) bad.body()).code());
    }

    @Test
    void reattestationForwardsBothStepsAndValidatesTheUpstreamShape() throws Exception {
        handler = s -> new Reply(201, "{\"challengeId\":\"" + UUID1 + "\",\"attestationChallenge\":\"AAAA\",\"expiresAt\":\"2026-11-22T13:00:00Z\",\"x\":1}",
            Map.of(), 0);
        RelayResponse step1 = relay(relayConfig(), null).issueReattestationChallenge(appRequest("/v1/org-a/app-a/hml/reattestations/challenges", "{}"), "hml");
        assertEquals(201, step1.status());
        assertEquals(UUID1, ((Enrollment.ReattestationChallengeResponse) step1.body()).challengeId());
        assertEquals("/v1/org-a/app-a/hml/reattestations/challenges", seen.get(0).path());
        JsonNode sent = Support.JSON.readTree(seen.get(0).body());
        assertEquals("https://consumer.example/v1/org-a/app-a/hml/reattestations/challenges", sent.get("request").get("uri").asText());
        assertFalse(sent.has("context"), "o repasse não manda contexto: a chave da instalação autoriza o passo");

        handler = s -> new Reply(200, "{\"installationId\":\"" + UUID1 + "\",\"challengeId\":\"" + UUID2 + "\",\"reattestedAt\":\"2026-11-22T13:00:00Z\","
            + "\"hardwareStatus\":\"hardware\",\"attestationStatus\":\"verified\",\"buildMatchState\":\"match\",\"appIdentityState\":\"match\",\"replayed\":false}",
            Map.of(), 0);
        RelayResponse step2 = relay(relayConfig(), null).reattest(appRequest("/v1/org-a/app-a/hml/reattestations", "{\"k\":1}"), null);
        assertEquals(200, step2.status());
        assertEquals("hardware", ((Enrollment.ReattestationResponse) step2.body()).hardwareStatus());
        assertEquals("/v1/org-a/app-a/hml/reattestations", seen.get(1).path());
        assertFalse(seen.get(1).body().contains(Support.SECRET_BEARER));

        // Resposta 2xx sem os campos do contrato: falha do upstream, nunca repassada ao app.
        handler = s -> new Reply(201, "{\"challengeId\":\"" + UUID1 + "\"}", Map.of(), 0);
        RelayResponse bad = relay(relayConfig(), null).issueReattestationChallenge(appRequest("/x", "{}"), null);
        assertEquals(503, bad.status());
        handler = s -> new Reply(200, "{\"installationId\":\"not-a-uuid\",\"challengeId\":\"" + UUID2 + "\"}", Map.of(), 0);
        assertEquals(503, relay(relayConfig(), null).reattest(appRequest("/x", "{}"), null).status());
    }

    @Test
    void reattestationErrorMap() {
        Object[][] cases = {
            {403, "reattestation-disabled", 403, "reattestation-disabled"},
            {403, "reattestation-unsupported", 403, "reattestation-unsupported"},
            {403, "workload-scope", 502, "sentomaru-integration-error"},
            {503, "verifier-unavailable", 503, "verifier-unavailable"},
            {503, "store-unavailable", 503, "sentomaru-unavailable"},
            {422, "hardware-not-proven", 422, "hardware-not-proven"},
            {401, "proof-invalid", 401, "proof-invalid"},
            {409, "challenge-used", 409, "challenge-used"},
        };
        for (Object[] c : cases) {
            handler = s -> new Reply((Integer) c[0], "{\"code\":\"" + c[1] + "\",\"attestationReason\":\"aaguid_mismatch\"}", Map.of(), 0);
            RelayResponse r = relay(relayConfig(), null).reattest(appRequest("/v1/org-a/app-a/hml/reattestations", "{}"), null);
            assertEquals(c[2], r.status(), c[0] + " " + c[1]);
            assertEquals(c[3], ((ApiError) r.body()).code(), c[0] + " " + c[1]);
        }
    }

    @Test
    void errorMapForTheApp() {
        Object[][] cases = {
            // status do Sentomaru, código, status para o app, código para o app
            {400, "request-format", 400, "request-format"},
            {409, "replay", 409, "replay"},
            {422, "hardware-not-proven", 422, "hardware-not-proven"},
            {401, "proof-invalid", 401, "proof-invalid"},
            {401, "challenge-invalid", 401, "challenge-invalid"},
            {401, "workload-required", 502, "sentomaru-integration-error"},
            {403, "session-expired", 403, "session-expired"},
            {403, "installation-suspended", 403, "installation-suspended"},
            {403, "workload-scope", 502, "sentomaru-integration-error"},
            {404, "route-format", 502, "sentomaru-integration-error"},
            {500, "internal-error", 503, "sentomaru-unavailable"},
            {503, "store-unavailable", 503, "sentomaru-unavailable"},
            {400, "Bad Code With Spaces", 400, "integrity-error"},
        };
        for (Object[] c : cases) {
            handler = s -> new Reply((Integer) c[0], "{\"code\":\"" + c[1] + "\"}", Map.of(), 0);
            RelayResponse r = relay(relayConfig(), null).completeEnrollment(appRequest("/v1/org-a/app-a/hml/installations", "{}"), null);
            assertEquals(c[2], r.status(), c[0] + " " + c[1]);
            assertEquals(c[3], ((ApiError) r.body()).code(), c[0] + " " + c[1]);
        }
    }

    @Test
    void rateLimitCarriesRetryAfter() {
        handler = s -> new Reply(429, "{\"code\":\"rate-limited\"}", Map.of("Retry-After", "42"), 0);
        RelayResponse r = relay(relayConfig(), null).completeEnrollment(appRequest("/v1/org-a/app-a/hml/installations", "{}"), null);
        assertEquals(429, r.status());
        assertEquals("42", r.headers().get("Retry-After"));
    }

    @Test
    void gateKillSwitchEnvironmentBodyLimitAndFormat() {
        SentomaruConfig disabled = SentomaruConfig.builder().environment("development").enabled(false).org("o").app("a").env("hml")
            .logger(logger).build();
        RelayResponse d = new Relay(disabled, null, null, null).completeEnrollment(appRequest("/x", "{}"), null);
        assertEquals(503, d.status());
        assertEquals("sentomaru-disabled", ((ApiError) d.body()).code());

        Relay relay = relay(relayConfig(), null);
        RelayResponse env = relay.completeEnrollment(appRequest("/x", "{}"), "prod");
        assertEquals(404, env.status());
        assertEquals("sentomaru-env-unknown", ((ApiError) env.body()).code());

        FakeRequest big = FakeRequest.neutral("both", 65537);
        assertEquals(413, relay.completeEnrollment(big, null).status());

        FakeRequest bad = appRequest("//evil.example/x", "{}");
        RelayResponse f = relay.completeEnrollment(bad, null);
        assertEquals(400, f.status());
        assertEquals("forward-format", ((ApiError) f.body()).code());
        assertEquals(0, seen.size(), "nada disso chama o Sentomaru");
    }

    @Test
    void challengeNeedsSessionCallerAndAuthorizer() {
        handler = s -> new Reply(201, "{\"challengeId\":\"" + UUID1 + "\",\"challenge\":\"c\",\"attestationChallenge\":\"a\",\"expiresAt\":\"2026-11-18T13:00:00Z\"}",
            Map.of(), 0);
        Relay withAuthorizer = relay(relayConfig(), (caller, req) -> null);
        FakeRequest req = appRequest("/c", "{\"publicKeyPem\":\"PEM\"}");
        assertEquals(401, withAuthorizer.issueChallenge(req, null, null).status());
        assertEquals("authentication-required", ((ApiError) withAuthorizer.issueChallenge(req, null, null).body()).code());
        assertEquals(403, withAuthorizer.issueChallenge(req, null, Map.of("sub", "user-1")).status());
        assertEquals(403, withAuthorizer.issueChallenge(req, null, Map.of("sub", "anonymous", "tenant", "t")).status());
        assertEquals(0, seen.size());

        RelayResponse ok = withAuthorizer.issueChallenge(req, null, Map.of("sub", "user-1", "tenant", "tenant-1"));
        assertEquals(201, ok.status());
        JsonNode sent = jsonOf(seen.get(0).body());
        assertEquals("user-1", sent.get("subject").asText());
        assertEquals("tenant-1", sent.get("tenant").asText());
        assertEquals("PEM", sent.get("publicKeyPem").asText());

        RelayResponse noAuthorizer = relay(relayConfig(), null).issueChallenge(req, null, Map.of("sub", "user-1", "tenant", "tenant-1"));
        assertEquals(503, noAuthorizer.status(), "sem autorizador o desafio é recusado (falha fechada)");

        RelayResponse denied = relay(relayConfig(), (caller, r) -> new RelayResponse(403, ApiError.of("tenant-not-allowed"), Map.of()))
            .issueChallenge(req, null, Map.of("sub", "user-1", "tenant", "tenant-1"));
        assertEquals(403, denied.status());
    }

    private static JsonNode jsonOf(String text) {
        try {
            return Support.JSON.readTree(text);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void noticesAreRateLimited() {
        long[] now = {0};
        Notices n = new Notices(() -> now[0]);
        assertTrue(n.missingCallerLogDue());
        assertFalse(n.missingCallerLogDue());
        now[0] = 59_000_000_000L;
        assertFalse(n.missingCallerLogDue());
        now[0] = 61_000_000_000L;
        assertTrue(n.missingCallerLogDue());
        assertTrue(n.firstDefaultPolicy());
        assertFalse(n.firstDefaultPolicy());
        List<String> unused = new ArrayList<>();
        assertTrue(unused.isEmpty());
    }
}
