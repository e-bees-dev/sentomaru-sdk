package br.com.ebees.sentomaru.verifier.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Plano 46 / W-B02 (w191): paridade do Shield Web com o Sentomaru.AspNetCore em presença transacional, recibo de presença e DBSC. Vetores do contrato,
 * os mesmos que o .NET e o porte Node leem: contracts/web/web-presence-receipt-vectors-v1.json, contracts/web/web-presence-vectors-v1.json
 * (challengeInputsRefused) e contracts/web/web-presence-sdk-vectors-v1.json (o membro presence que o SDK do navegador produz).
 */
class WebPresenceParityTest {
    private static final String BASE_PATH = "/v1/acme/web/prd";

    private static JsonNode vectors(String file) throws IOException {
        Path root = Path.of("").toAbsolutePath();
        while (!Files.exists(root.resolve("contracts/web/" + file))) {
            root = root.getParent();
        }
        return HttpSentomaruClient.JSON.readTree(Files.readString(root.resolve("contracts/web/" + file)));
    }

    /** Servidor local: responde por "MÉTODO caminho" e guarda o que chegou (método, caminho bruto, cabeçalho de contrato, corpo). */
    private static final class Local implements AutoCloseable {
        final HttpServer server;
        final List<String> seen = new ArrayList<>();
        final List<String> bodies = new ArrayList<>();
        final List<String> contract = new ArrayList<>();
        final Map<String, Object[]> answers = new ConcurrentHashMap<>();

        Local() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", exchange -> {
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String key = exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath().substring(BASE_PATH.length());
                synchronized (this) {
                    seen.add(key);
                    bodies.add(body);
                    contract.add(String.valueOf(exchange.getRequestHeaders().getFirst("Sentomaru-Web-Contract")));
                }
                assertEquals("Bearer tok", exchange.getRequestHeaders().getFirst("Authorization"));
                Object[] answer = answers.getOrDefault(key, new Object[] {200, "{}"});
                byte[] bytes = ((String) answer[1]).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders((int) answer[0], bytes.length == 0 ? -1 : bytes.length);
                if (bytes.length > 0) {
                    exchange.getResponseBody().write(bytes);
                }
                exchange.close();
            });
            server.start();
        }

        HttpWebShieldClient client() {
            return new HttpWebShieldClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort()), "acme", "web", "prd", "tok", false, Map.of(),
                Duration.ofSeconds(5));
        }

        JsonNode body(int index) throws IOException {
            return HttpSentomaruClient.JSON.readTree(bodies.get(index));
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    @Test
    void everyReceiptVectorGivesTheExpectedAnswerWithThePemAndWithAKeyIdLookup() throws IOException {
        JsonNode v = vectors("web-presence-receipt-vectors-v1.json");
        assertEquals(19, v.get("cases").size());
        String published = v.get("keys").get("published").asText();
        String other = v.get("keys").get("other").asText();
        String keyId = v.get("keyId").asText();
        for (JsonNode c : v.get("cases")) {
            String name = c.get("name").asText();
            boolean expected = c.get("verifies").asBoolean();
            boolean usesPublished = "published".equals(c.get("key").asText());
            assertEquals(expected, WebPresence.verifyReceipt(c.get("receipt"), usesPublished ? published : other), name);
            Function<String, String> lookup = id -> usesPublished ? (keyId.equals(id) ? published : null) : other;
            assertEquals(expected, WebPresence.verifyReceipt(c.get("receipt"), lookup), name + " (lookup)");
        }
    }

    @Test
    void badReceiptInputIsFalseNeverAnExceptionAndMatchesComparesTheFiveMembers() throws IOException {
        JsonNode v = vectors("web-presence-receipt-vectors-v1.json");
        JsonNode valid = null;
        for (JsonNode c : v.get("cases")) {
            if ("valid".equals(c.get("name").asText())) {
                valid = c.get("receipt");
            }
        }
        assertNotNull(valid);
        for (String pem : new String[] {null, "", "not a pem", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"}) {
            assertFalse(WebPresence.verifyReceipt(valid, pem));
        }
        assertFalse(WebPresence.verifyReceipt(valid, id -> {
            throw new IllegalStateException("boom");
        }));
        assertFalse(WebPresence.verifyReceipt(valid, id -> null));
        ObjectNode stringTime = valid.deepCopy();
        stringTime.put("verifiedAt", "4102444800");
        assertNull(WebPresence.receiptMessage(stringTime));
        assertEquals(12, new String(WebPresence.receiptMessage(valid), StandardCharsets.UTF_8).split("\n").length);
        String scope = valid.get("scope").asText();
        String subject = valid.get("subjectRef").asText();
        String operation = valid.get("operation").asText();
        String operationId = valid.get("operationId").asText();
        String digest = valid.get("payloadDigest").asText();
        assertTrue(WebPresence.receiptMatches(valid, scope, subject, operation, operationId, digest));
        assertFalse(WebPresence.receiptMatches(valid, scope + "x", subject, operation, operationId, digest));
        assertFalse(WebPresence.receiptMatches(valid, scope, subject, operation, operationId + "x", digest));
        assertFalse(WebPresence.receiptMatches(valid, scope, subject, operation, operationId, null));
    }

    @Test
    void everyRefusedChallengeInputIsRefusedBeforeAnyRequestAndTheBaseOneGoesOut() throws IOException {
        JsonNode v = vectors("web-presence-vectors-v1.json");
        assertEquals(15, v.get("challengeInputsRefused").size());
        try (Local local = new Local()) {
            HttpWebShieldClient client = local.client();
            int sent = 0;
            for (JsonNode c : v.get("challengeInputsRefused")) {
                int before = local.seen.size();
                HttpWebShieldClient.WebCallResult r = client.createPresenceChallenge(c.get("subjectRef").asText(), c.get("operation").asText(),
                    c.get("operationId").asText(), c.get("payloadDigest").asText());
                boolean refusedByChallenge = r.status() == 400 && "web-presence-format".equals(r.code());
                assertTrue(refusedByChallenge || assertionFor(c) == null, c.get("name").asText());
                // A challenge input out of format never reaches the server; a bad nonce is not a challenge input, so the assertion builder refuses it.
                if (refusedByChallenge) {
                    assertEquals(before, local.seen.size(), c.get("name").asText());
                } else {
                    sent++;
                }
            }
            assertEquals(4, sent, "only the four nonce vectors are refused by the assertion builder instead of the challenge");
            local.seen.clear();
            local.bodies.clear();
            JsonNode base = v.get("challenges").get(0);
            assertEquals("base", base.get("name").asText());
            local.answers.put("POST /web/presence-challenges", new Object[] {200,
                "{\"challenge\":\"" + base.get("challenge").asText() + "\",\"nonce\":\"" + base.get("nonce").asText() + "\",\"expiresInSeconds\":300}"});
            HttpWebShieldClient.WebCallResult ok = client.createPresenceChallenge(base.get("subjectRef").asText(), base.get("operation").asText(),
                base.get("operationId").asText(), base.get("payloadDigest").asText());
            assertTrue(ok.ok());
            assertNotNull(assertionFor(base));
            assertEquals(List.of("POST /web/presence-challenges"), local.seen);
            assertEquals(List.of("subjectRef", "operation", "operationId", "payloadDigest"), fieldNames(local.body(0)));
        }
    }

    private static WebPresence.Assertion assertionFor(JsonNode c) {
        return WebPresence.buildAssertion(c.get("subjectRef").asText(), c.get("operationId").asText(), c.get("payloadDigest").asText(),
            c.get("nonce").asText(), "AleAf8J7vPALMjvRVszz9w", List.of("https://shop.example.test"), "eyJ9", "AAAA", "AAAA");
    }

    @Test
    void theSdkPresenceMemberBuildsUnchangedAndTheEvaluationCarryingItGoesAsContractV2() throws IOException {
        JsonNode v = vectors("web-presence-sdk-vectors-v1.json");
        JsonNode p = v.get("evaluation").get("presence");
        String digest = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(HexFormat.of().parseHex(v.get("presenceChallenge").get("payloadDigestHex").asText()));
        List<String> origins = new ArrayList<>();
        p.get("origins").forEach(o -> origins.add(o.asText()));
        WebPresence.Assertion built = WebPresence.buildAssertion(p.get("subjectRef").asText(), p.get("operationId").asText(), digest,
            p.get("nonce").asText(), p.get("credentialId").asText(), origins, p.get("clientDataJson").asText(), p.get("authenticatorData").asText(),
            p.get("signature").asText());
        assertNotNull(built);
        assertNull(WebPresence.buildAssertion(built.subjectRef(), built.operationId(), digest, built.nonce(), built.credentialId(),
            List.of(origins.get(0), origins.get(0)), built.clientDataJson(), built.authenticatorData(), built.signature()), "repeated origin");
        assertNull(WebPresence.buildAssertion(built.subjectRef(), built.operationId(), digest, built.nonce(), built.credentialId(),
            List.of("http://shop.example.test"), built.clientDataJson(), built.authenticatorData(), built.signature()), "plain http origin");
        try (Local local = new Local()) {
            local.answers.put("POST /web/evaluations", new Object[] {200, "{\"advisory\":true,\"mode\":\"shadow\",\"recommendation\":\"allow\"}"});
            HttpWebShieldClient client = local.client();
            assertEquals("200", client.evaluateWebPolicy(v.get("evaluation").get("operation").asText(), List.of(), built).outcome());
            assertEquals("200", client.evaluateWebPolicy("login", List.of()).outcome());
            assertEquals(List.of("2", "null"), local.contract);
            ObjectNode expected = ((ObjectNode) p.deepCopy());
            expected.put("payloadDigest", digest);
            assertEquals(expected, local.body(0).get("presence"));
        }
        // Expected value computed here (a 43-character digest literal reads as a credential to check_secrets.py): raw SHA-256, base64url.
        byte[] text = "pedido: 1 item, R$ 10,00".getBytes(StandardCharsets.UTF_8);
        String expectedDigest;
        try {
            expectedDigest = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(text));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        assertEquals(expectedDigest, WebPresence.payloadDigest(text));
        assertTrue(WebPresence.canonicalBase64Url(WebPresence.payloadDigest(text), 32));
    }

    @Test
    void presenceRoutesLocalRefusalsAnswerChecksAndThe422Slug() throws IOException {
        JsonNode reg = vectors("web-presence-sdk-vectors-v1.json").get("registration");
        List<String> origins = new ArrayList<>();
        reg.get("origins").forEach(o -> origins.add(o.asText()));
        WebPresence.Registration registration = new WebPresence.Registration(reg.get("subjectRef").asText(), reg.get("rpId").asText(), origins,
            reg.get("clientDataJson").asText(), reg.get("attestationObject").asText(), reg.get("credentialId").asText());
        String challenge = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
        try (Local local = new Local()) {
            local.answers.put("POST /web/presence-credentials/challenges", new Object[] {200, "{\"challenge\":\"" + challenge + "\",\"expiresInSeconds\":300}"});
            local.answers.put("POST /web/presence-credentials", new Object[] {201, "{\"outcome\":\"registered\"}"});
            local.answers.put("POST /web/presence-credentials/status", new Object[] {200, "{\"registered\":1,\"lastUsedAt\":null}"});
            local.answers.put("DELETE /web/presence-credentials/u%3A7f3a", new Object[] {200, "{\"deleted\":2}"});
            HttpWebShieldClient client = local.client();
            assertTrue(client.createPresenceRegistrationChallenge(registration.subjectRef()).ok());
            assertEquals("registered", client.registerPresenceCredential(registration).data().get("outcome").asText());
            assertEquals(1, client.getPresenceCredentialStatus(registration.subjectRef()).data().get("registered").asInt());
            assertEquals(2, client.revokePresenceCredentials("u:7f3a").data().get("deleted").asInt());
            assertEquals(List.of("POST /web/presence-credentials/challenges", "POST /web/presence-credentials", "POST /web/presence-credentials/status",
                "DELETE /web/presence-credentials/u%3A7f3a"), local.seen);
            assertEquals(List.of("subjectRef", "rpId", "origins", "clientDataJson", "attestationObject", "credentialId"), fieldNames(local.body(1)));

            int before = local.seen.size();
            for (HttpWebShieldClient.WebCallResult r : List.of(client.createPresenceRegistrationChallenge("u 1"),
                client.registerPresenceCredential(new WebPresence.Registration("u_1", "shop.example.test", List.of(), "eyJ9", "AAAA", "AAAA")),
                client.getPresenceCredentialStatus(""), client.revokePresenceCredentials("../x"))) {
                assertEquals(400, r.status());
                assertEquals("web-presence-format", r.code());
            }
            assertEquals(before, local.seen.size());

            local.answers.put("POST /web/presence-credentials/challenges", new Object[] {200, "{\"challenge\":\"short\",\"expiresInSeconds\":300}"});
            HttpWebShieldClient.WebCallResult bad = client.createPresenceRegistrationChallenge("u_1");
            assertEquals(502, bad.status());
            assertEquals("invalid-response", bad.code());
            local.answers.put("POST /web/presence-credentials", new Object[] {422,
                "{\"code\":\"web-presence-registration-refused\",\"reason\":\"challenge-mismatch\"}"});
            HttpWebShieldClient.WebCallResult refused = client.registerPresenceCredential(registration);
            assertEquals("web-presence-registration-refused", refused.code());
            assertEquals("challenge-mismatch", refused.reason());
            local.answers.put("POST /web/presence-credentials/status", new Object[] {404, "{\"error\":\"web-presence-off\"}"});
            assertEquals("web-presence-off", client.getPresenceCredentialStatus("u_1").code());
        }
        HttpWebShieldClient down = new HttpWebShieldClient(URI.create("http://127.0.0.1:1"), "acme", "web", "prd", "tok", false, Map.of(),
            Duration.ofMillis(500));
        assertEquals(0, down.getPresenceCredentialStatus("u_1").status());
    }

    @Test
    void dbscRoutesNetworkChangedLeftOutWhenUnknownAnswersCheckedAndRefreshSignalsIntoFraud() throws IOException {
        String refresh = "{\"advisory\":true,\"state\":\"verified\",\"signals\":[{\"signalId\":\"WEB_DBSC_BINDING_DOWNGRADE\",\"state\":\"NOT_DETECTED\"},"
            + "{\"signalId\":\"WEB_DBSC_SESSION_HIJACK\",\"state\":\"DETECTED\"},{\"signalId\":\"WEB_SESSION_KEY_MISSING\",\"state\":\"DETECTED\"}]}";
        try (Local local = new Local()) {
            local.answers.put("POST /web/dbsc/challenges", new Object[] {200, "{\"advisory\":true,\"challenge\":\"c1\",\"expiresAt\":\"2100-01-01T00:05:00Z\"}"});
            local.answers.put("POST /web/dbsc/registrations", new Object[] {200, "{\"advisory\":true,\"state\":\"registered\"}"});
            local.answers.put("POST /web/dbsc/refreshes", new Object[] {200, refresh});
            local.answers.put("DELETE /web/dbsc/sessions/s%2F1", new Object[] {204, ""});
            HttpWebShieldClient client = local.client();
            assertTrue(client.issueDbscChallenge("s1").ok());
            assertEquals("registered", client.registerDbscSession("s1", "h.p.s", "https://shop.example.test/dbsc/start").data().get("state").asText());
            HttpWebShieldClient.WebCallResult refreshed = client.refreshDbscSession("s1", "h.p.s", "https://shop.example.test/dbsc/refresh", null);
            assertTrue(refreshed.ok());
            assertEquals(204, client.deleteDbscSession("s/1").status());
            client.reportWebLoginFraud("u1", null, "login", null, "web", null, null, refreshed.data());
            assertEquals(List.of("POST /web/dbsc/challenges", "POST /web/dbsc/registrations", "POST /web/dbsc/refreshes", "DELETE /web/dbsc/sessions/s%2F1",
                "POST /fraud/evaluate"), local.seen);
            assertFalse(local.body(2).has("networkChanged"));
            assertEquals(HttpSentomaruClient.JSON.readTree("{\"dbscBindingDowngrade\":false,\"dbscSessionHijack\":true}"), local.body(4).get("webSignals"));
            client.refreshDbscSession("s1", "h.p.s", "a", true);
            assertTrue(local.body(5).get("networkChanged").asBoolean());
            assertEquals(2, WebPresence.dbscSignalPairs(refreshed.data()).size());
            assertNull(WebPresence.dbscWebSignals(HttpSentomaruClient.JSON.readTree("{\"signals\":[]}")));
            assertNull(WebPresence.dbscWebSignals(HttpSentomaruClient.JSON.readTree(
                "{\"signals\":[{\"signalId\":\"WEB_DBSC_SESSION_HIJACK\",\"state\":\"UNKNOWN\"}]}")));
            assertNull(WebPresence.dbscWebSignals(null));
            assertThrows(IllegalArgumentException.class, () -> client.issueDbscChallenge(""));
            assertThrows(IllegalArgumentException.class, () -> client.deleteDbscSession(".."));
            local.answers.put("POST /web/dbsc/refreshes", new Object[] {200, "{\"advisory\":false,\"state\":\"verified\"}"});
            assertEquals("invalid-response", client.refreshDbscSession("s1", "j", "a", null).code());
        }
    }

    @Test
    void evaluationAnswerShapeFollowsTheDotNetRule() throws IOException {
        String advisory = "{\"advisory\":true,\"mode\":\"shadow\",\"recommendation\":\"challenge\"}";
        String enforced = "{\"advisory\":false,\"mode\":\"enforce\",\"recommendation\":\"challenge\",\"challengeKind\":\"step_up\"}";
        try (Local local = new Local()) {
            URI base = URI.create("http://127.0.0.1:" + local.server.getAddress().getPort());
            HttpWebShieldClient v1 = new HttpWebShieldClient(base, "acme", "web", "prd", "tok", false, Map.of(), Duration.ofSeconds(5));
            HttpWebShieldClient v2 = new HttpWebShieldClient(base, "acme", "web", "prd", "tok", true, Map.of(), Duration.ofSeconds(5));
            HttpWebShieldClient closed = new HttpWebShieldClient(base, "acme", "web", "prd", "tok", false, Map.of("pix_transfer", "fail-closed"),
                Duration.ofSeconds(5));
            local.answers.put("POST /web/evaluations", new Object[] {200, advisory});
            assertEquals("200", v1.evaluateWebPolicy("pix_transfer", List.of()).outcome());
            local.answers.put("POST /web/evaluations", new Object[] {200, enforced});
            HttpWebShieldClient.WebPolicyOutcome imposed = v2.evaluateWebPolicy("pix_transfer", List.of());
            assertEquals("enforced", imposed.outcome());
            assertTrue(imposed.requiresStepUp() && !imposed.failClosedTriggered());
            // The enforced shape to a v1 call, a non-step_up kind, the old {"enforced": true} field and an empty body are not this contract.
            for (Object[] c : new Object[][] {{v1, enforced}, {v2, enforced.replace("step_up", "presence_signature")}, {v2, "{\"enforced\":true}"},
                {v1, "{}"}, {v1, "{\"advisory\":true,\"mode\":\"shadow\"}"}}) {
                local.answers.put("POST /web/evaluations", new Object[] {200, c[1]});
                HttpWebShieldClient.WebPolicyOutcome out = ((HttpWebShieldClient) c[0]).evaluateWebPolicy("pix_transfer", List.of());
                assertEquals("invalid_response", out.outcome(), (String) c[1]);
                assertEquals(502, out.status());
                assertFalse(out.requiresStepUp());
                assertNull(out.response());
            }
            local.answers.put("POST /web/evaluations", new Object[] {200, "{\"enforced\":true}"});
            HttpWebShieldClient.WebPolicyOutcome failClosed = closed.evaluateWebPolicy("pix_transfer", List.of());
            assertEquals("invalid_response", failClosed.outcome());
            assertTrue(failClosed.requiresStepUp() && failClosed.failClosedTriggered());
        }
    }

    private static List<String> fieldNames(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }
}
