package br.com.ebees.sentomaru.verifier.spring;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Contra o Tomcat de verdade (não o MockMvc): é aqui que o corpo CRU e o caminho CRU se provam: corpo chunked (sem Content-Length),
 * binário, byte a byte, e o caminho em percent-encoding exatamente como o cliente enviou.
 */
@SpringBootTest(classes = {TestApp.class, StarterRealServerTest.Claims.class}, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
        "sentomaru.environment=development",
        "sentomaru.public-base-url=https://consumer.example",
        "sentomaru.org=org-a", "sentomaru.app=app-a", "sentomaru.env=hml",
        "sentomaru.workload-token=synthetic-workload-token-for-tests",
        "spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration,"
            + "org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration,"
            + "org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration"
    })
class StarterRealServerTest {
    static final FakeSentomaru SENTOMARU = new FakeSentomaru();
    private static final ObjectMapper JSON = new ObjectMapper();

    @TestConfiguration
    static class Claims {
        @Bean
        SentomaruClaimsProvider claims() {
            return request -> Map.of("sub", "user-1", "tenant", "tenant-1");
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("sentomaru.base-address", SENTOMARU::baseAddress);
    }

    @AfterAll
    static void stop() {
        SENTOMARU.close();
    }

    @Value("${local.server.port}")
    int port;

    @BeforeEach
    void reset() {
        SENTOMARU.reset();
    }

    private HttpRequest.Builder signed(String pathAndQuery) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + pathAndQuery))
            .header("Content-Type", "application/octet-stream").header("Signature-Input", "sig1=(\"@method\");created=1")
            .header("Signature", "sig1=:AAAA:");
    }

    @Test
    void chunkedBinaryBodyReachesSentomaruAndTheControllerByteForByte() throws Exception {
        byte[] body = new byte[40_000];
        new Random(7).nextBytes(body);
        // ofInputStream não declara o tamanho: o corpo vai em Transfer-Encoding: chunked, sem Content-Length.
        HttpResponse<String> response = HttpClient.newHttpClient().send(
            signed("/api/ops?x=%2F%7e&y=a+b").POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body))).build(),
            HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        JsonNode echoed = JSON.readTree(response.body());
        assertEquals(body.length, echoed.get("length").asInt());
        assertArrayEquals(body, echoed.get("text").asText().getBytes(StandardCharsets.ISO_8859_1), "o controller recebe os mesmos bytes");

        JsonNode sent = SENTOMARU.seen.get(0).body().get("request");
        assertArrayEquals(body, Base64.getDecoder().decode(sent.get("body").asText()));
        assertEquals("https://consumer.example/api/ops?x=%2F%7e&y=a+b", sent.get("uri").asText(), "caminho e query saem como o cliente enviou");
        assertTrue(sent.get("headers").has("signature") && sent.get("headers").has("content-type"));
        assertTrue(!sent.get("headers").has("content-length") || sent.get("headers").get("content-length").size() <= 1);
    }

    @Test
    void chunkedBodyOverTheLimitIs413AndSentomaruIsNotCalled() throws Exception {
        byte[] body = new byte[65537];
        HttpResponse<String> response = HttpClient.newHttpClient().send(
            signed("/api/ops").POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body))).build(),
            HttpResponse.BodyHandlers.ofString());
        assertEquals(413, response.statusCode());
        assertEquals("body-limit", JSON.readTree(response.body()).get("code").asText());
        assertEquals(0, SENTOMARU.seen.size());
    }

    @Test
    void percentEncodedUtf8PathIsKeptRaw() throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
            signed("/api/caf%C3%A9").POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        assertEquals("https://consumer.example/api/caf%C3%A9", SENTOMARU.seen.get(0).body().get("request").get("uri").asText());
    }

    @Test
    void emptyBodyIsAnEmptyString() throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
            signed("/api/ops").POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        assertEquals("", SENTOMARU.seen.get(0).body().get("request").get("body").asText());
    }
}
