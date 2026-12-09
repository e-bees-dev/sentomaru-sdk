package br.com.ebees.sentomaru.verifier.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import br.com.ebees.sentomaru.verifier.core.Support.FakeRequest;
import br.com.ebees.sentomaru.verifier.core.Support.RecordingLogger;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Camadas B (decisão), C (configuração), E (@target-uri e negativos) e a ligação de token: dados neutros em
 * {@code contracts/sdk/server-adapter-vectors-v1.json}, os mesmos que os demais portes leem.
 */
class VectorsTest {
    private static final JsonNode VECTORS = Support.readRepoJson("contracts/sdk/server-adapter-vectors-v1.json");
    private static final JsonNode BASE = VECTORS.get("base");

    // ---- configuração a partir do JSON ----

    static SentomaruConfig.Builder builderFrom(JsonNode overrides, SentomaruLogger logger) {
        Map<String, JsonNode> merged = new HashMap<>();
        BASE.properties().forEach(e -> merged.put(e.getKey(), e.getValue()));
        if (overrides != null) {
            overrides.properties().forEach(e -> merged.put(e.getKey(), e.getValue()));
        }
        SentomaruConfig.Builder b = SentomaruConfig.builder().logger(logger);
        merged.forEach((key, v) -> {
            switch (key) {
                case "environment" -> b.environment(text(v));
                case "enabled" -> b.enabled(v.asBoolean());
                case "disabledAcknowledged" -> b.disabledAcknowledged(v.asBoolean());
                case "baseAddress" -> b.baseAddress(text(v));
                case "publicBaseUrl" -> b.publicBaseUrl(text(v));
                case "knownProxies" -> b.knownProxies(strings(v));
                case "org" -> b.org(text(v));
                case "app" -> b.app(text(v));
                case "env" -> b.env(text(v));
                case "workloadToken" -> b.workloadToken(text(v));
                case "timeoutMs" -> b.timeoutMs(v.asLong());
                case "enrollmentTimeoutMs" -> b.enrollmentTimeoutMs(v.asLong());
                case "failOpen" -> b.failOpen(v.asBoolean());
                case "allowAnonymousContext" -> b.allowAnonymousContext(v.asBoolean());
                case "tokenBindingIdpIssuer" -> b.tokenBindingIdpIssuer(text(v));
                case "challengeHandler", "bypassValidation" -> { /* tratados pelo teste */ }
                default -> throw new IllegalStateException("chave de configuração desconhecida no vetor: " + key);
            }
        });
        return b;
    }

    private static String text(JsonNode v) {
        return v == null || v.isNull() ? null : v.asText();
    }

    private static List<String> strings(JsonNode v) {
        List<String> out = new ArrayList<>();
        if (v != null && v.isArray()) {
            v.forEach(x -> out.add(x.asText()));
        }
        return out;
    }

    // ---- B: decisão ----

    @TestFactory
    Stream<DynamicTest> decisionTable() {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode v : VECTORS.get("decisions")) {
            tests.add(DynamicTest.dynamicTest(v.get("id").asText(), () -> runDecision(v)));
        }
        return tests.stream();
    }

    private void runDecision(JsonNode v) {
        RecordingLogger logger = new RecordingLogger();
        JsonNode cfg = v.get("config");
        SentomaruConfig.Builder builder = builderFrom(cfg, logger);
        SentomaruConfig config;
        if (cfg != null && cfg.has("bypassValidation")) {
            cfg.get("bypassValidation").properties().forEach(e -> {
                switch (e.getKey()) {
                    case "failOpen" -> builder.failOpen(e.getValue().asBoolean());
                    case "enabled" -> builder.enabled(e.getValue().asBoolean());
                    default -> throw new IllegalStateException(e.getKey());
                }
            });
            config = builder.buildUnchecked();
        } else {
            config = builder.build();
        }

        List<EvaluationRequest> calls = new ArrayList<>();
        SentomaruClient client = new SentomaruClient() {
            @Override
            public ClientResult<EvaluationResponse> evaluate(EvaluationRequest request) {
                calls.add(request);
                JsonNode ev = v.get("evaluate");
                assertNotNull(ev, "este vetor não deveria chamar o Sentomaru");
                if (ev.has("throws")) {
                    throw new IllegalStateException("network boom");
                }
                if (ev.get("ok").asBoolean()) {
                    try {
                        return ClientResult.success(Support.JSON.treeToValue(ev.get("value"), EvaluationResponse.class), 200);
                    } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                        throw new IllegalStateException(e);
                    }
                }
                return ClientResult.failure(ev.get("status").asInt(), ev.get("code").asText());
            }

            @Override
            public ClientResult<Enrollment.ChallengeResponse> issueChallenge(Enrollment.ChallengeRequest request) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.EnrollmentResponse> completeEnrollment(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.RenewalResponse> renewSession(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.ReattestationChallengeResponse> issueReattestationChallenge(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.ReattestationResponse> reattest(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Boolean> releaseOperation(String installationId, String operationId) {
                throw new UnsupportedOperationException();
            }
        };

        ChallengeHandler handler = null;
        if (cfg != null && cfg.has("challengeHandler")) {
            handler = switch (cfg.get("challengeHandler").asText()) {
                case "proceed" -> ctx -> ChallengeHandler.Decision.PROCEED;
                case "refuse" -> ctx -> ChallengeHandler.Decision.REFUSE;
                case "throw" -> ctx -> {
                    throw new IllegalStateException("hook boom");
                };
                default -> throw new IllegalStateException();
            };
        }

        JsonNode req = v.get("request");
        FakeRequest request = FakeRequest.neutral(req.get("proof").asText(), req.has("bodyBytes") ? req.get("bodyBytes").asInt() : 1);
        if (req.has("url")) {
            request.rawTarget = req.get("url").asText();
        }
        Map<String, String> claims = null;
        JsonNode principal = v.get("principal");
        if (principal != null && !principal.isNull()) {
            claims = new HashMap<>();
            for (Map.Entry<String, JsonNode> e : principal.properties()) {
                claims.put(e.getKey(), e.getValue().asText());
            }
        }
        JsonNode r = v.get("route");
        Route route = Route.of(r.get("operation").asText())
            .withAllowOperationReplay(r.has("allowOperationReplay") && r.get("allowOperationReplay").asBoolean())
            .withAssuranceLevel(r.has("assuranceLevel") && r.get("assuranceLevel").asText().equals("observe")
                ? Route.AssuranceLevel.OBSERVE : Route.AssuranceLevel.ZERO_TRUST);

        Decision decision = new EvaluationPipeline(config, client, new Notices(), null, handler, null).decide(request, claims, route);

        JsonNode expect = v.get("expect");
        assertEquals(expect.get("kind").asText().toUpperCase(), decision.kind().name());
        if (expect.get("kind").asText().equals("proceed")) {
            assertEquals(expect.get("reason").asText(), decision.reason().value());
        } else {
            assertEquals(expect.get("status").asInt(), decision.statusCode());
            assertEquals(expect.get("error"), Support.JSON.valueToTree(decision.error()));
        }
        if (expect.has("evaluationHas")) {
            assertNotNull(decision.evaluation().completionReceipt(), "o recibo segue como campo opaco");
        }

        // Nunca vazam: Authorization, Cookie, token de workload, sujeito.
        String everything = logger.all() + Support.JSON.valueToTree(calls);
        for (String secret : new String[] {Support.SECRET_BEARER, Support.SECRET_COOKIE, BASE.get("workloadToken").asText()}) {
            assertFalse(everything.contains(secret), "vazou " + secret);
        }
        assertFalse(logger.all().contains("user-1"), "o sujeito não vai a log");
        // Sentomaru só é chamado quando há o que avaliar, e no máximo uma vez.
        assertTrue(calls.size() <= 1);
        for (EvaluationRequest call : calls) {
            assertEquals(route.operation(), call.operation(), "a operação é a da rota");
            assertTrue(call.request().headers().keySet().stream().noneMatch(k -> k.equals("authorization") || k.equals("cookie")));
        }
        if (List.of("proof-absent", "proof-only-signature", "proof-blank", "no-principal", "principal-reserved-anonymous",
            "evaluation-forward-format", "evaluation-body-limit").contains(v.get("id").asText())) {
            assertEquals(0, calls.size(), v.get("id").asText() + " não pode chamar o Sentomaru");
        }
    }

    // ---- C: configuração ----

    @TestFactory
    Stream<DynamicTest> configuration() {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode v : VECTORS.get("config")) {
            tests.add(DynamicTest.dynamicTest(v.get("id").asText(), () -> {
                SentomaruConfig.Builder builder = builderFrom(v.get("input"), new RecordingLogger());
                if (v.has("ok")) {
                    assertNotNull(builder.build());
                    return;
                }
                SentomaruConfigException e = assertThrows(SentomaruConfigException.class, builder::build);
                String expected = v.get("error").asText();
                assertTrue(e.errors().stream().anyMatch(m -> m.contains(expected)), expected + " não está em " + e.errors());
            }));
        }
        return tests.stream();
    }

    // ---- E: @target-uri ----

    @TestFactory
    Stream<DynamicTest> targetUri() {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode v : VECTORS.get("targets")) {
            tests.add(DynamicTest.dynamicTest(v.get("id").asText(), () -> {
                SentomaruConfig config = builderFrom(v.get("config"), new RecordingLogger()).build();
                JsonNode req = v.get("request");
                FakeRequest request = new FakeRequest();
                request.rawTarget = req.get("url").asText();
                request.remoteAddress = req.has("remoteAddress") ? req.get("remoteAddress").asText() : null;
                request.encrypted = req.has("encrypted") && req.get("encrypted").asBoolean();
                if (req.has("host")) {
                    request.header("Host", req.get("host").asText());
                }
                if (req.has("headers")) {
                    req.get("headers").properties().forEach(e -> {
                        if (e.getValue().isArray()) {
                            e.getValue().forEach(x -> request.header(e.getKey(), x.asText()));
                        } else {
                            request.header(e.getKey(), e.getValue().asText());
                        }
                    });
                }
                String override = v.has("routeOverride") ? v.get("routeOverride").asText() : null;
                if (v.get("expect").has("error")) {
                    assertThrows(ForwardFormatException.class, () -> EnvelopeBuilder.targetUri(request, config, override));
                } else {
                    assertEquals(v.get("expect").get("uri").asText(), EnvelopeBuilder.targetUri(request, config, override));
                }
            }));
        }
        return tests.stream();
    }

    // ---- métrica local de recusas ----

    private static SentomaruClient answering(String json, int failStatus, String failCode) {
        return answering(json, failStatus, failCode, new ArrayList<>());
    }

    private static SentomaruClient answering(String json, int failStatus, String failCode, List<EvaluationRequest> seen) {
        return new SentomaruClient() {
            @Override
            public ClientResult<EvaluationResponse> evaluate(EvaluationRequest request) {
                seen.add(request);
                if (json == null && failCode == null) {
                    throw new AssertionError("sem prova o Sentomaru não é chamado");
                }
                if (json == null) {
                    return ClientResult.failure(failStatus, failCode);
                }
                try {
                    return ClientResult.success(Support.JSON.readValue(json, EvaluationResponse.class), 200);
                } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                    throw new IllegalStateException(e);
                }
            }

            @Override
            public ClientResult<Enrollment.ChallengeResponse> issueChallenge(Enrollment.ChallengeRequest request) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.EnrollmentResponse> completeEnrollment(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.RenewalResponse> renewSession(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.ReattestationChallengeResponse> issueReattestationChallenge(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Enrollment.ReattestationResponse> reattest(Enrollment.Envelope envelope) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ClientResult<Boolean> releaseOperation(String installationId, String operationId) {
                throw new UnsupportedOperationException();
            }
        };
    }

    // #507: x-sentomaru-location chega à avaliação byte a byte (presente, ausente, malformado) e nunca ao log.
    @Test
    void locationHeaderIsForwardedUnchangedAndNeverLogged() {
        RecordingLogger logger = new RecordingLogger();
        SentomaruConfig config = builderFrom(null, logger).build();
        List<EvaluationRequest> seen = new ArrayList<>();
        EvaluationPipeline pipeline = new EvaluationPipeline(config,
            answering("{\"proofStatus\":\"valid\",\"policyStatus\":\"e\",\"recommendedAction\":\"allow\"}", 0, null, seen),
            new Notices(), null, null, null);
        String declared = "{\"latitude\": -23.5505,\"longitude\":-46.6333 , \"accuracy\":12.0}";
        String malformed = "nao-e-json;;";
        Map<String, String> claims = Map.of("sub", "u1", "tenant", "t1");
        FakeRequest present = FakeRequest.neutral("both", 1);
        present.header("X-Sentomaru-Location", declared);
        FakeRequest bad = FakeRequest.neutral("both", 1);
        bad.header("X-Sentomaru-Location", malformed);
        pipeline.decide(present, claims, Route.of("submit"));
        pipeline.decide(FakeRequest.neutral("both", 1), claims, Route.of("submit"));
        pipeline.decide(bad, claims, Route.of("submit"));
        assertEquals(3, seen.size());
        assertEquals(List.of(declared), seen.get(0).request().headers().get("x-sentomaru-location"));
        assertFalse(seen.get(1).request().headers().containsKey("x-sentomaru-location"), "ausente: o adaptador não inventa");
        assertEquals(List.of(malformed), seen.get(2).request().headers().get("x-sentomaru-location"));
        assertFalse(logger.all().contains("-23.5505") || logger.all().contains("nao-e-json"), "a coordenada nunca vai ao log");
    }

    @Test
    void localRefusalMetricCountsByClosedCode() {
        List<DecisionEvent> seen = new ArrayList<>();
        SentomaruConfig config = builderFrom(null, new RecordingLogger()).build();
        Map<String, String> claims = Map.of("sub", "u-secreto", "tenant", "t-secreto");
        Route route = Route.of("submit");
        java.util.function.Function<SentomaruClient, EvaluationPipeline> pipeline =
            c -> new EvaluationPipeline(config, c, new Notices(), null, null, seen::add);

        pipeline.apply(answering(null, 0, null)).decide(FakeRequest.neutral("none", 1), claims, route);
        pipeline.apply(answering("{\"proofStatus\":\"valid\",\"policyStatus\":\"e\",\"recommendedAction\":\"allow\"}", 0, null))
            .decide(FakeRequest.neutral("both", 1), claims, route);
        pipeline.apply(answering(null, 403, "codigo-novo-do-servidor")).decide(FakeRequest.neutral("both", 1), claims, route);
        pipeline.apply(answering("{\"proofStatus\":\"valid\",\"policyStatus\":\"e\",\"recommendedAction\":\"deny\",\"reasonCodes\":[\"u-secreto\"]}", 0, null))
            .decide(FakeRequest.neutral("both", 1), claims, route);

        assertEquals(List.of(
            new DecisionEvent("submit", "refused", 401, "proof-required"),
            new DecisionEvent("submit", "verified", 200, null),
            new DecisionEvent("submit", "refused", 403, "other"),
            new DecisionEvent("submit", "refused", 403, "other")), seen);
        assertFalse(seen.toString().contains("secreto"));
        assertNull(new DecisionEvent("submit", "verified", 200).code(), "o construtor antigo segue sem código");

        Decision decision = new EvaluationPipeline(config, answering(null, 0, null), new Notices(), null, null, e -> {
            throw new IllegalStateException("metric");
        }).decide(FakeRequest.neutral("none", 1), claims, route);
        assertEquals(401, decision.statusCode());
        assertEquals("proof-required", decision.error().code());
    }

    // ---- ligação de token (E-06) ----

    @Test
    void tokenBinding() {
        for (JsonNode v : VECTORS.get("tokenBinding")) {
            String got = TokenBinding.compute(v.get("org").asText(), v.get("app").asText(), v.get("idpIssuer").asText(),
                v.get("sub").asText(), v.get("tokenIdentifier").asText());
            if (v.get("expect").isNull()) {
                assertNull(got);
            } else {
                assertEquals(v.get("expect").asText(), got);
            }
        }
    }
}
