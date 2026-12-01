package br.com.ebees.sentomaru.verifier.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import br.com.ebees.sentomaru.verifier.core.Support.FakeRequest;
import com.fasterxml.jackson.databind.JsonNode;
import java.net.URI;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Camada A: o envelope sai como o .NET o monta. Lê {@code verification/sdk/vectors/sdk-vectors-v1.json} (o mesmo que o SDK, o .NET e o
 * Python leem): para cada vetor positivo da rota {@code evaluation}, a requisição que chega ao consumidor produz exatamente o
 * {@code targetUri}, o método e o corpo do vetor.
 */
class EnvelopeTest {
    private static SentomaruConfig config(String publicBase) {
        return SentomaruConfig.builder().baseAddress("https://sentomaru.example").publicBaseUrl(publicBase).org("org-a").app("app-a").env("hml")
            .workloadToken("synthetic-workload-token-for-tests").logger(new Support.RecordingLogger()).build();
    }

    @TestFactory
    Stream<DynamicTest> sharedSdkVectorsEvaluationRoute() {
        JsonNode vectors = Support.readRepoJson("verification/sdk/vectors/sdk-vectors-v1.json").get("vectors");
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode v : vectors) {
            if (!v.get("route").asText().equals("evaluation") || !v.get("kind").asText().equals("positive")) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest(v.get("id").asText(), () -> {
                JsonNode in = v.get("input");
                URI target = URI.create(in.get("targetUri").asText());
                String origin = target.getScheme() + "://" + target.getRawAuthority();
                FakeRequest request = new FakeRequest();
                request.method = in.get("method").asText().toLowerCase(Locale.ROOT); // o método sai em maiúsculas
                request.rawTarget = target.getRawPath() + (target.getRawQuery() == null ? "" : "?" + target.getRawQuery());
                in.get("headers").properties().forEach(e -> request.header(e.getKey(), e.getValue().asText()));
                request.header("Authorization", "Bearer never").header("Cookie", "never=1");
                request.body = Base64.getDecoder().decode(in.get("body").asText());
                ForwardedMessage message = EnvelopeBuilder.build(request, config(origin), null);
                assertEquals(in.get("targetUri").asText(), message.uri());
                assertEquals(in.get("method").asText(), message.method());
                assertEquals(in.get("body").asText(), message.body());
                assertFalse(message.headers().containsKey("authorization") || message.headers().containsKey("cookie"));
                assertTrue(EnvelopeBuilder.FORWARDED_HEADERS.containsAll(message.headers().keySet()));
            }));
        }
        assertTrue(tests.size() >= 30, "esperava os vetores positivos da rota evaluation");
        return tests.stream();
    }

    @Test
    void emptyBodyIsEmptyString() throws Exception {
        FakeRequest r = FakeRequest.neutral("both", 0);
        assertEquals("", EnvelopeBuilder.build(r, config("https://consumer.example"), null).body());
    }

    @Test
    void bodyAtLimitPassesAndAboveFails() throws Exception {
        assertEquals(65536, Base64.getDecoder().decode(
            EnvelopeBuilder.build(FakeRequest.neutral("both", 65536), config("https://consumer.example"), null).body()).length);
        FakeRequest big = FakeRequest.neutral("both", 65537);
        assertThrows(BodyTooLargeException.class, () -> EnvelopeBuilder.build(big, config("https://consumer.example"), null));
    }

    @Test
    void duplicateSignalsAreDroppedAndOtherDuplicatesKept() throws Exception {
        FakeRequest r = FakeRequest.neutral("both", 1);
        r.header("X-Sentomaru-Signals", "{\"a\":1}").header("X-Sentomaru-Signals", "{\"a\":2}");
        r.header("Content-Digest", "a").header("content-digest", "b");
        ForwardedMessage m = EnvelopeBuilder.build(r, config("https://consumer.example"), null);
        assertFalse(m.headers().containsKey("x-sentomaru-signals"), "dois valores de sinais são descartados");
        assertEquals(List.of("a", "b"), m.headers().get("content-digest"));
        FakeRequest one = FakeRequest.neutral("both", 1);
        one.header("X-Sentomaru-Signals", "{\"a\":1}");
        assertEquals(List.of("{\"a\":1}"), EnvelopeBuilder.build(one, config("https://consumer.example"), null).headers().get("x-sentomaru-signals"));
    }

    @Test
    void methodIsUpperCased() throws Exception {
        FakeRequest r = FakeRequest.neutral("both", 1);
        r.method = "patch";
        assertEquals("PATCH", EnvelopeBuilder.build(r, config("https://consumer.example"), null).method());
    }

    @Test
    void binaryBodyIsByteForByte() throws Exception {
        FakeRequest r = FakeRequest.neutral("both", 0);
        r.body = new byte[256];
        for (int i = 0; i < 256; i++) {
            r.body[i] = (byte) i;
        }
        byte[] back = Base64.getDecoder().decode(EnvelopeBuilder.build(r, config("https://consumer.example"), null).body());
        assertEquals(256, back.length);
        for (int i = 0; i < 256; i++) {
            assertEquals((byte) i, back[i]);
        }
    }

    @Test
    void secretsNeverLeaveInTheEnvelope() throws Exception {
        FakeRequest r = FakeRequest.neutral("both", 1);
        r.header("X-Custom", "v").header("Proxy-Authorization", "p");
        String json = Support.JSON.writeValueAsString(EnvelopeBuilder.build(r, config("https://consumer.example"), null));
        assertFalse(json.contains(Support.SECRET_BEARER) || json.contains(Support.SECRET_COOKIE) || json.contains("x-custom")
            || json.toLowerCase(Locale.ROOT).contains("proxy-authorization"));
    }
}
