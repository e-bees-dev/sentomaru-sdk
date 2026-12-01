package br.com.ebees.sentomaru.verifier.spring;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

/** O Sentomaru de mentira: grava o que recebe e responde o que o teste mandar. */
final class FakeSentomaru implements AutoCloseable {
    record Seen(String path, String authorization, JsonNode body) {
    }

    record Reply(int status, String body) {
    }

    static final String ALLOW = "{\"proofStatus\":\"valid\",\"policyStatus\":\"evaluated\",\"recommendedAction\":\"allow\","
        + "\"installationId\":\"6f1c2d3e-0000-4000-8000-000000000001\"}";

    static Reply action(String action, String extra) {
        return new Reply(200, "{\"proofStatus\":\"valid\",\"policyStatus\":\"evaluated\",\"recommendedAction\":\"" + action + "\"" + extra + "}");
    }

    final List<Seen> seen = new CopyOnWriteArrayList<>();
    volatile Function<Seen, Reply> handler = s -> new Reply(200, ALLOW);
    private final HttpServer server;
    private final ObjectMapper json = new ObjectMapper();

    FakeSentomaru() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.createContext("/", exchange -> {
            JsonNode body = json.readTree(exchange.getRequestBody().readAllBytes());
            Seen s = new Seen(exchange.getRequestURI().getRawPath(), exchange.getRequestHeaders().getFirst("Authorization"), body);
            seen.add(s);
            Reply r = handler.apply(s);
            byte[] bytes = r.body().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(r.status(), bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
            exchange.close();
        });
        server.start();
    }

    String baseAddress() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    void reset() {
        seen.clear();
        handler = s -> new Reply(200, ALLOW);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
