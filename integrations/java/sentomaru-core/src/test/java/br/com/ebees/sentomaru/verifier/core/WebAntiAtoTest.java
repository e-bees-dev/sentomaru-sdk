package br.com.ebees.sentomaru.verifier.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * #635: auxiliares de Anti-ATO e dos cabeçalhos da borda com os mesmos casos neutros dos demais portes
 * (contracts/sdk/web-anti-ato-vectors-v1.json). Classes de falha: valor nulo ou de outro tipo enviado como false; checagem de credencial
 * vazada incompleta enviada como "não vazou"; cabeçalho da borda lido sem a chave, sem o segredo certo ou de provedor não listado;
 * cabeçalho repetido aceito; ASN fora da lista do integrador enviado como "limpo".
 */
class WebAntiAtoTest {

    private static final JsonNode VECTORS = Support.readRepoJson("contracts/sdk/web-anti-ato-vectors-v1.json");
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() { };

    private static Map<String, Object> map(JsonNode node) {
        return node == null || node.isNull() ? null : HttpSentomaruClient.JSON.convertValue(node, MAP);
    }

    @Test
    void antiAtoWebSignalsAndLeakedCredentialSignal() {
        assertTrue(VECTORS.get("antiAtoWebSignals").size() >= 8);
        for (JsonNode c : VECTORS.get("antiAtoWebSignals")) {
            assertEquals(map(c.get("expected")), WebAntiAto.webSignals(map(c.get("input"))), c.get("name").asText());
        }
        for (JsonNode c : VECTORS.get("leakedCredentialSignal")) {
            assertEquals(map(c.get("expected")), WebAntiAto.leakedCredentialSignal(map(c.get("input"))), c.get("name").asText());
        }
    }

    @Test
    void edgeWebSignalsFromAMapAndFromACaseInsensitiveLookup() {
        assertTrue(VECTORS.get("edgeWebSignals").size() >= 25);
        for (JsonNode c : VECTORS.get("edgeWebSignals")) {
            JsonNode o = c.get("options");
            List<String> providers = new ArrayList<>();
            o.get("trustedProviders").forEach(p -> providers.add(p.asText()));
            List<Long> asns = new ArrayList<>();
            o.get("datacenterOrTorAsns").forEach(a -> asns.add(a.asLong()));
            WebAntiAto.EdgeSignalOptions options = new WebAntiAto.EdgeSignalOptions(o.get("trustEdgeHeaders").asBoolean(),
                o.get("sharedSecret").isNull() ? null : o.get("sharedSecret").asText(), providers, asns);
            Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            Map<String, List<String>> titled = new java.util.LinkedHashMap<>();
            c.get("headers").properties().forEach(e -> {
                List<String> values = new ArrayList<>();
                e.getValue().forEach(v -> values.add(v.asText()));
                headers.put(e.getKey(), values);
                titled.put(e.getKey().toUpperCase(Locale.ROOT), values);
            });
            String name = c.get("name").asText();
            assertEquals(map(c.get("expected")), WebAntiAto.edgeWebSignals(titled, options), name);
            assertEquals(map(c.get("expected")), WebAntiAto.edgeWebSignals(n -> headers.getOrDefault(n, List.of()), options), name);
        }
        assertEquals(null, WebAntiAto.edgeWebSignals(Map.<String, List<String>>of(), WebAntiAto.EdgeSignalOptions.off()));
    }

    @Test
    void reportWebLoginFraudMergesTheFilteredMembers() throws IOException {
        AtomicReference<String> seen = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.set(new String(exchange.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
            byte[] answer = "{\"decision\":\"Allow\",\"riskScore\":0}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        try {
            HttpWebShieldClient client = new HttpWebShieldClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort()), "ebees",
                "portal", "hml", "tok", false, Map.of(), Duration.ofSeconds(5));
            for (JsonNode c : VECTORS.get("reportWebLoginFraud")) {
                JsonNode in = c.get("input");
                String challenge = in.has("challengeResult") ? in.get("challengeResult").asText() : null;
                assertTrue(client.reportWebLoginFraud("uid-1", null, "web_login", null, "web", challenge, map(in.get("antiAtoSignals"))).ok());
                JsonNode sent = HttpSentomaruClient.JSON.readTree(seen.get());
                assertEquals(map(c.get("expectedWebSignals")), map(sent.get("webSignals")), c.get("name").asText());
            }
        } finally {
            server.stop(0);
        }
    }
}
