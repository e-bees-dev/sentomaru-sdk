package br.com.ebees.sentomaru.verifier.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class HttpWebShieldClientTest {

    @Test
    void webDeviceIdAndPseudonymMatchTheVectorsSharedByTheSixServerSdks() throws IOException {
        Path root = Path.of("").toAbsolutePath();
        while (!Files.exists(root.resolve("contracts/sdk/server-adapter-vectors-v1.json"))) {
            root = root.getParent();
        }
        JsonNode vectors = HttpSentomaruClient.JSON.readTree(Files.readString(root.resolve("contracts/sdk/server-adapter-vectors-v1.json")));
        JsonNode refs = HttpSentomaruClient.JSON.readTree(Files.readString(root.resolve("contracts/sdk/pseudonym-ref-vectors-v1.json")))
            .get("pseudonymizeRef");
        assertTrue(vectors.get("webDeviceId").size() >= 7 && refs.size() >= 5);
        for (JsonNode c : vectors.get("webDeviceId")) {
            JsonNode in = c.get("input");
            assertEquals(c.get("expected").asText(),
                WebShieldSupport.webDeviceId(in.get(0).asText(), in.get(1).asText(), in.get(2).asText()), c.get("name").asText());
        }
        for (JsonNode c : refs) {
            List<String> parts = new ArrayList<>();
            c.get("parts").forEach(p -> parts.add(p.asText()));
            assertEquals(c.get("expected").asText(),
                WebShieldSupport.pseudonymizeRef(c.get("key").asText(), c.get("domain").asText(), parts.toArray(String[]::new)),
                c.get("name").asText());
        }
    }

    @Test
    void theSevenRoutesAgainstALocalServer() throws IOException {
        List<String> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            assertEquals("Bearer tok", exchange.getRequestHeaders().getFirst("Authorization"));
            String path = exchange.getRequestURI().getRawPath();
            seen.add(exchange.getRequestMethod() + " " + path + (path.endsWith("/fraud/evaluate") ? "" : " " + body));
            int status = 200;
            if (path.endsWith("/moved")) {
                exchange.getResponseHeaders().add("Location", "/elsewhere");
                status = 307;
            }
            byte[] answer = "{\"advisory\":false,\"mode\":\"enforce\",\"recommendation\":\"challenge\",\"challengeKind\":\"step_up\"}"
                .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        try {
            URI base = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            HttpWebShieldClient client = new HttpWebShieldClient(base, "o", "a", "hml", "tok", true, Map.of("pix", "fail-closed"),
                Duration.ofSeconds(5));
            assertTrue(client.relayCspReport("{}".getBytes(StandardCharsets.UTF_8), null).ok());
            assertEquals("enforced", client.evaluateWebPolicy("pix", List.of()).outcome());
            assertTrue(client.registerWebSessionKey(Map.of("sessionRef", "r")).ok());
            assertTrue(client.deleteWebSessionKey("a/b").ok());
            assertTrue(client.issueWebSessionNonce("r").ok());
            assertTrue(client.checkWebSessionProof(Map.of("sessionRef", "r")).ok());
            assertTrue(client.reportWebLoginFraud("u1", null, "login", "t1", "chrome").ok());
            assertEquals(List.of(
                "POST /v1/o/a/hml/web/csp-reports {}",
                "POST /v1/o/a/hml/web/evaluations {\"operation\":\"pix\",\"signals\":[]}",
                "POST /v1/o/a/hml/web/session-keys {\"sessionRef\":\"r\"}",
                "DELETE /v1/o/a/hml/web/session-keys/a%2Fb ",
                "POST /v1/o/a/hml/web/session-nonces {\"sessionRef\":\"r\"}",
                "POST /v1/o/a/hml/web/session-proofs {\"sessionRef\":\"r\"}",
                "POST /v1/o/a/hml/fraud/evaluate"), seen);
            assertEquals(307, client.deleteWebSessionKey("moved").status());
            assertEquals(8, seen.size());
        } finally {
            server.stop(0);
        }
        HttpWebShieldClient down = new HttpWebShieldClient(URI.create("http://127.0.0.1:1"), "o", "a", "hml", "tok", false,
            Map.of("pix", "fail-closed"), Duration.ofSeconds(1));
        HttpWebShieldClient.WebPolicyOutcome outcome = down.evaluateWebPolicy("pix", List.of());
        assertTrue(outcome.requiresStepUp() && outcome.failClosedTriggered());
        assertEquals(0, down.deleteWebSessionKey("r").status());
    }
}
