package br.com.ebees.sentomaru.verifier.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

@SpringBootTest(classes = {TestApp.class, StarterMockMvcTest.Metrics.class}, properties = {
    "sentomaru.environment=development",
    "sentomaru.public-base-url=https://consumer.example",
    "sentomaru.org=org-a", "sentomaru.app=app-a", "sentomaru.env=hml",
    "sentomaru.workload-token=synthetic-workload-token-for-tests",
    "sentomaru.timeout=1s",
    "sentomaru.enrollment.enabled=true",
    "spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration,"
        + "org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration,"
        + "org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration"
})
@AutoConfigureMockMvc
class StarterMockMvcTest {
    static final FakeSentomaru SENTOMARU = new FakeSentomaru();

    @TestConfiguration
    static class Metrics {
        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("sentomaru.base-address", SENTOMARU::baseAddress);
    }

    @AfterAll
    static void stopSentomaru() {
        SENTOMARU.close();
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    MeterRegistry meters;

    @BeforeEach
    void reset() {
        SENTOMARU.reset();
    }

    private static Principal user(String sub, String tenant) {
        Jwt.Builder jwt = Jwt.withTokenValue("opaque-token-never-forwarded").header("alg", "none").subject(sub).claim("sid", "session-1")
            .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60));
        if (tenant != null) {
            jwt.claim("tenant", tenant);
        }
        return new JwtAuthenticationToken(jwt.build(), AuthorityUtils.NO_AUTHORITIES);
    }

    private static MockHttpServletRequestBuilder signed(String path, byte[] body) {
        return post(path).contentType("application/json").content(body)
            .header("Signature-Input", "sig1=(\"@method\");created=1").header("Signature", "sig1=:AAAA:")
            .header("Authorization", "Bearer user-secret-token").header("Cookie", "session=secret");
    }

    private static final String ADMITTED = ",\"installationId\":\"6f1c2d3e-0000-4000-8000-000000000001\",\"operationId\":\"op-0123456789abcdef\",\"firstAdmission\":true";
    private static final String REPLAYED = ",\"installationId\":\"6f1c2d3e-0000-4000-8000-000000000001\",\"operationId\":\"op-0123456789abcdef\",\"firstAdmission\":false";

    private void admit(String extra) {
        SENTOMARU.handler = s -> s.path().endsWith("/release") ? new FakeSentomaru.Reply(204, "") : FakeSentomaru.action("allow", extra);
    }

    private long releases() {
        return SENTOMARU.seen.stream().filter(s -> s.path().endsWith("/release")).count();
    }

    @Test
    void a5xxAfterAFirstAdmissionReleasesTheOperationId() throws Exception {
        admit(ADMITTED);
        mvc.perform(signed("/api/status/503", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isServiceUnavailable());
        assertEquals(1, releases());
        FakeSentomaru.Seen release = SENTOMARU.seen.get(SENTOMARU.seen.size() - 1);
        assertEquals("/v1/org-a/app-a/hml/installations/6f1c2d3e-0000-4000-8000-000000000001/operations/op-0123456789abcdef/release",
            release.path());
        assertEquals("Bearer synthetic-workload-token-for-tests", release.authorization());
    }

    @Test
    void anUnhandledExceptionAfterAFirstAdmissionReleasesTheOperationId() {
        admit(ADMITTED);
        assertThrows(jakarta.servlet.ServletException.class,
            () -> mvc.perform(signed("/api/boom", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1"))));
        assertEquals(1, releases());
    }

    @Test
    void a2xxOr4xxNeverReleasesTheOperationId() throws Exception {
        admit(ADMITTED);
        for (int code : new int[] {200, 201, 204, 400, 404, 409, 422, 499}) {
            mvc.perform(signed("/api/status/" + code, "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
                .andExpect(status().is(code));
        }
        assertEquals(0, releases());
    }

    @Test
    void aReplayedAdmissionOrANoIdVerdictNeverReleases() throws Exception {
        admit(REPLAYED);
        mvc.perform(signed("/api/status/503", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isConflict());
        // Rota que aceita repetição: firstAdmission=false segue, mas o id não é nosso para liberar.
        SENTOMARU.reset();
        admit("");
        mvc.perform(signed("/api/status/503", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isServiceUnavailable());
        assertEquals(0, releases());
    }

    @Test
    void aFailedReleaseNeverReplacesTheOperationsResponse() throws Exception {
        SENTOMARU.handler = s -> s.path().endsWith("/release") ? new FakeSentomaru.Reply(500, "{\"code\":\"internal-error\"}")
            : FakeSentomaru.action("allow", ADMITTED);
        mvc.perform(signed("/api/status/502", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isBadGateway()).andExpect(jsonPath("$.code").value(502));
        assertEquals(1, releases());
    }

    @Test
    void unsignedRequestIs401ProofRequiredAndSentomaruIsNotCalled() throws Exception {
        mvc.perform(post("/api/ops").contentType("application/json").content("{}").principal(user("user-1", "tenant-1")))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("proof-required"));
        assertEquals(0, SENTOMARU.seen.size());
    }

    @Test
    void allowRunsTheControllerWithTheSameBodyAndTheEnvelopeIsExact() throws Exception {
        byte[] body = "{\"valor\":\"ação\"}".getBytes(StandardCharsets.UTF_8);
        mvc.perform(signed("/api/ops", body).queryParam("x", "1").principal(user("user-1", "tenant-1")))
            .andExpect(status().isOk()).andExpect(jsonPath("$.length").value(body.length)).andExpect(jsonPath("$.reason").value("verified"));

        FakeSentomaru.Seen seen = SENTOMARU.seen.get(0);
        assertEquals("/v1/org-a/app-a/hml/evaluations", seen.path());
        assertEquals("Bearer synthetic-workload-token-for-tests", seen.authorization());
        assertEquals("submit", seen.body().get("operation").asText());
        assertEquals("https://consumer.example/api/ops?x=1", seen.body().get("request").get("uri").asText());
        assertEquals("POST", seen.body().get("request").get("method").asText());
        assertEquals(Base64.getEncoder().encodeToString(body), seen.body().get("request").get("body").asText());
        assertEquals("user-1", seen.body().get("context").get("subject").asText());
        assertEquals("tenant-1", seen.body().get("context").get("tenant").asText());
        String sent = seen.body().toString().toLowerCase();
        assertFalse(sent.contains("user-secret-token") || sent.contains("session=secret") || sent.contains("opaque-token-never-forwarded"));
        assertFalse(seen.body().get("request").get("headers").has("authorization"));
    }

    @Test
    void noAuthenticatedPrincipalIs403CallerContextMissing() throws Exception {
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)))
            .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("caller-context-missing"));
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", null)))
            .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("caller-context-missing"));
        assertEquals(0, SENTOMARU.seen.size());
    }

    @Test
    void denyChallengeAndReplayMapToTheDocumentedResponses() throws Exception {
        SENTOMARU.handler = s -> FakeSentomaru.action("deny", ",\"reasonCodes\":[\"device-compromised\"]");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("device-compromised"));

        SENTOMARU.handler = s -> FakeSentomaru.action("challenge", ",\"challengeKind\":\"fresh_signals\"");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("challenge-required"))
            .andExpect(jsonPath("$.challengeKind").value("fresh_signals"));

        SENTOMARU.handler = s -> FakeSentomaru.action("allow", ",\"operationId\":\"op-1\",\"firstAdmission\":false");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("operation-replayed"));
        mvc.perform(signed("/api/replayable", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isOk());
    }

    @Test
    void stepUpHookBeanIsConsulted() throws Exception {
        SENTOMARU.handler = s -> FakeSentomaru.action("challenge", ",\"challengeKind\":\"step_up\",\"reasonCodes\":[\"proceed-me\"]");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isOk()).andExpect(jsonPath("$.reason").value("step_up_proceeded"));
        SENTOMARU.handler = s -> FakeSentomaru.action("challenge", ",\"challengeKind\":\"step_up\",\"reasonCodes\":[\"other\"]");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.challengeKind").value("step_up"));
    }

    @Test
    void sentomaruDownIs503NeverAnAllow() throws Exception {
        SENTOMARU.handler = s -> new FakeSentomaru.Reply(503, "{\"code\":\"store-unavailable\"}");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("store-unavailable"));
        SENTOMARU.handler = s -> new FakeSentomaru.Reply(401, "{\"code\":\"workload-required\"}");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("integrity-unavailable"));
    }

    @Test
    void bodyOverTheLimitIs413WithoutCallingSentomaru() throws Exception {
        mvc.perform(signed("/api/ops", new byte[65537]).principal(user("user-1", "tenant-1")))
            .andExpect(status().isPayloadTooLarge()).andExpect(jsonPath("$.code").value("body-limit"));
        assertEquals(0, SENTOMARU.seen.size());
        mvc.perform(signed("/api/ops", new byte[65536]).principal(user("user-1", "tenant-1"))).andExpect(status().isOk());
        assertEquals(1, SENTOMARU.seen.size());
    }

    @Test
    void targetUriKeepsTheContextPathAndTheRawQuery() throws Exception {
        mvc.perform(post(java.net.URI.create("/ctx/api/ops?q=a%20b+c%2F")).contextPath("/ctx").contentType("application/json").content("{}")
                .header("Signature-Input", "sig1=(\"@method\");created=1").header("Signature", "sig1=:AAAA:")
                .principal(user("user-1", "tenant-1")))
            .andExpect(status().isOk());
        // A query chega como foi escrita; o adaptador a repassa sem decodificar nem recodificar.
        assertEquals("https://consumer.example/ctx/api/ops?q=a%20b+c%2F", SENTOMARU.seen.get(0).body().get("request").get("uri").asText());
    }

    @Test
    void observeNeverBlocksAndUnannotatedRoutesAreUntouched() throws Exception {
        mvc.perform(post("/api/observe").content("{}")).andExpect(status().isOk()).andExpect(jsonPath("$.ran").value(true));
        SENTOMARU.handler = s -> FakeSentomaru.action("deny", ",\"reasonCodes\":[\"x\"]");
        mvc.perform(signed("/api/observe", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isOk());
        SENTOMARU.seen.clear();
        mvc.perform(post("/api/plain")).andExpect(status().isOk()).andExpect(content().json("{\"plain\":true}"));
        assertEquals(0, SENTOMARU.seen.size());
    }

    @Test
    void micrometerCounterHasClosedLabelsOnly() throws Exception {
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1"))).andExpect(status().isOk());
        var counter = meters.find("sentomaru.decisions").tag("operation", "submit").tag("outcome", "verified").tag("status", "200").counter();
        assertTrue(counter != null && counter.count() >= 1);
        meters.getMeters().forEach(m -> m.getId().getTags().forEach(t -> assertTrue(
            Map.of("operation", 1, "outcome", 1, "status", 1, "code", 1).containsKey(t.getKey()), "rótulo fora do conjunto fechado: " + t.getKey())));
    }

    @Test
    void localRefusalCounterHasClosedCodeOnRefusalsOnly() throws Exception {
        mvc.perform(post("/api/ops").contentType("application/json").content("{}").principal(user("user-1", "tenant-1")))
            .andExpect(status().isUnauthorized());
        var unsigned = meters.find("sentomaru.refusals").tag("operation", "submit").tag("status", "401").tag("code", "proof-required").counter();
        assertTrue(unsigned != null && unsigned.count() >= 1);

        SENTOMARU.handler = s -> FakeSentomaru.action("deny", ",\"reasonCodes\":[\"user-1-segredo\"]");
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1")))
            .andExpect(status().isForbidden());
        var unknown = meters.find("sentomaru.refusals").tag("operation", "submit").tag("status", "403").tag("code", "other").counter();
        assertTrue(unknown != null && unknown.count() >= 1);

        SENTOMARU.reset();
        mvc.perform(signed("/api/ops", "{}".getBytes(StandardCharsets.UTF_8)).principal(user("user-1", "tenant-1"))).andExpect(status().isOk());
        meters.find("sentomaru.decisions").counters().forEach(c -> assertNull(c.getId().getTag("code"), "o contador de decisões não ganha rótulo"));
        meters.find("sentomaru.refusals").counters().forEach(c -> {
            assertNotEquals("200", c.getId().getTag("status"), "seguir não conta como recusa");
            assertFalse(c.getId().getTag("code").contains("segredo"), "reasonCode desconhecido vira other");
        });
    }

    // ---- repasse ----

    private static final String UUID1 = "6f1c2d3e-0000-4000-8000-000000000001";
    private static final String UUID2 = "6f1c2d3e-0000-4000-8000-000000000002";
    private static final String UUID3 = "6f1c2d3e-0000-4000-8000-000000000003";

    @Test
    void enrollmentRelayForwardsTheSignedEnvelope() throws Exception {
        SENTOMARU.handler = s -> new FakeSentomaru.Reply(201, "{\"installationId\":\"" + UUID1 + "\",\"sessionId\":\"" + UUID2 + "\",\"keyId\":\"" + UUID3
            + "\",\"hardwareStatus\":\"proven\",\"attestationStatus\":\"verified\"}");
        byte[] body = "{\"challenge\":\"c\"}".getBytes(StandardCharsets.UTF_8);
        mvc.perform(signed("/sentomaru/installations", body)).andExpect(status().isCreated())
            .andExpect(jsonPath("$.installationId").value(UUID1)).andExpect(jsonPath("$.attestationStatus").value("verified"));
        FakeSentomaru.Seen seen = SENTOMARU.seen.get(0);
        assertEquals("/v1/org-a/app-a/hml/installations", seen.path());
        assertEquals("https://consumer.example/sentomaru/installations", seen.body().get("request").get("uri").asText());
        assertEquals(Base64.getEncoder().encodeToString(body), seen.body().get("request").get("body").asText());

        mvc.perform(signed("/sentomaru/hml/installations", body)).andExpect(status().isCreated());
        mvc.perform(signed("/sentomaru/prod/installations", body)).andExpect(status().isNotFound())
            .andExpect(jsonPath("$.code").value("sentomaru-env-unknown"));
    }

    @Test
    void reattestationRoutesForwardBothStepsWithoutSessionAndHonorTheScope() throws Exception {
        SENTOMARU.handler = s -> new FakeSentomaru.Reply(201, "{\"challengeId\":\"" + UUID1 + "\",\"attestationChallenge\":\"AAAA\"}");
        byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
        mvc.perform(signed("/sentomaru/reattestations/challenges", body)).andExpect(status().isCreated())
            .andExpect(jsonPath("$.attestationChallenge").value("AAAA"));
        assertEquals("/v1/org-a/app-a/hml/reattestations/challenges", SENTOMARU.seen.get(0).path());
        assertEquals("https://consumer.example/sentomaru/reattestations/challenges", SENTOMARU.seen.get(0).body().get("request").get("uri").asText());

        SENTOMARU.handler = s -> new FakeSentomaru.Reply(200, "{\"installationId\":\"" + UUID1 + "\",\"challengeId\":\"" + UUID2
            + "\",\"hardwareStatus\":\"hardware\",\"attestationStatus\":\"verified\"}");
        mvc.perform(signed("/sentomaru/hml/reattestations", body)).andExpect(status().isOk()).andExpect(jsonPath("$.hardwareStatus").value("hardware"));
        assertEquals("/v1/org-a/app-a/hml/reattestations", SENTOMARU.seen.get(1).path());
        mvc.perform(signed("/sentomaru/prod/reattestations", body)).andExpect(status().isNotFound())
            .andExpect(jsonPath("$.code").value("sentomaru-env-unknown"));

        SENTOMARU.handler = s -> new FakeSentomaru.Reply(403, "{\"code\":\"reattestation-disabled\"}");
        mvc.perform(signed("/sentomaru/reattestations", body)).andExpect(status().isForbidden())
            .andExpect(jsonPath("$.code").value("reattestation-disabled"));
    }

    @Test
    void renewalAndRateLimit() throws Exception {
        SENTOMARU.handler = s -> new FakeSentomaru.Reply(429, "{\"code\":\"rate-limited\"}");
        mvc.perform(signed("/sentomaru/sessions", "{}".getBytes(StandardCharsets.UTF_8))).andExpect(status().isTooManyRequests())
            .andExpect(jsonPath("$.code").value("rate-limited"));
        SENTOMARU.handler = s -> new FakeSentomaru.Reply(500, "boom");
        mvc.perform(signed("/sentomaru/sessions", "{}".getBytes(StandardCharsets.UTF_8))).andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.code").value("sentomaru-unavailable"));
    }

    @Test
    void challengeNeedsAnAuthenticatedSessionAndAnAuthorizer() throws Exception {
        mvc.perform(post("/sentomaru/challenges").contentType("application/json").content("{}"))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("authentication-required"));
        // Autenticado, mas o consumidor não registrou o autorizador do chamador: falha fechada.
        mvc.perform(post("/sentomaru/challenges").contentType("application/json").content("{}").principal(user("user-1", "tenant-1")))
            .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("integrity-unavailable"));
        assertEquals(0, SENTOMARU.seen.size());
    }
}
