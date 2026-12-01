package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** Utilidades de teste: leitura dos vetores compartilhados, requisição neutra, registro de log. */
final class Support {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String SECRET_BEARER = "user-secret-token";
    static final String SECRET_COOKIE = "session=secret";

    private Support() {
    }

    static Path repoRoot() {
        String root = System.getProperty("sentomaru.repoRoot");
        if (root == null) {
            throw new IllegalStateException("sentomaru.repoRoot não definido (o build do Gradle define)");
        }
        return Path.of(root);
    }

    static JsonNode readRepoJson(String relative) {
        Path file = repoRoot().resolve(relative);
        if (!Files.isRegularFile(file)) {
            throw new IllegalStateException(relative + " não existe neste checkout. O arquivo de vetores compartilhados é entregue pela "
                + "sessão do porte Node (S0); sem ele este teste não pode provar paridade.");
        }
        try {
            return JSON.readTree(Files.readString(file, StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new IllegalStateException(relative, e);
        }
    }

    /** Log que guarda tudo: os testes afirmam o que foi e o que NUNCA foi registrado. */
    static final class RecordingLogger implements SentomaruLogger {
        final List<String> lines = new ArrayList<>();

        @Override
        public void info(String message) {
            lines.add("info: " + message);
        }

        @Override
        public void warn(String message) {
            lines.add("warn: " + message);
        }

        @Override
        public void error(String message) {
            lines.add("error: " + message);
        }

        String all() {
            return String.join("\n", lines);
        }
    }

    /** Requisição neutra de teste. */
    static final class FakeRequest implements RequestView {
        String method = "POST";
        String rawTarget = "/api/ops";
        final List<Map.Entry<String, String>> headers = new ArrayList<>();
        String remoteAddress;
        boolean encrypted;
        byte[] body = new byte[] {'x'};
        boolean bodyTooLarge;

        @Override
        public String method() {
            return method;
        }

        @Override
        public String rawTarget() {
            return rawTarget;
        }

        @Override
        public List<Map.Entry<String, String>> headers() {
            return headers;
        }

        @Override
        public String remoteAddress() {
            return remoteAddress;
        }

        @Override
        public boolean encrypted() {
            return encrypted;
        }

        @Override
        public byte[] body() {
            return body;
        }

        @Override
        public boolean bodyTooLarge() {
            return bodyTooLarge;
        }

        FakeRequest header(String name, String value) {
            headers.add(Map.entry(name, value));
            return this;
        }

        /** O equivalente de {@code neutralRequest} do porte Node: prova, Authorization e Cookie que NUNCA podem sair. */
        static FakeRequest neutral(String proof, int bodyBytes) {
            FakeRequest r = new FakeRequest();
            if (proof.equals("both") || proof.equals("input")) {
                r.header("Signature-Input", "sig1=(\"@method\");created=1");
            }
            if (proof.equals("both") || proof.equals("signature")) {
                r.header("Signature", "sig1=:AAAA:");
            }
            if (proof.equals("blank")) {
                r.header("Signature-Input", " ").header("Signature", "");
            }
            r.header("Content-Type", "application/json").header("Authorization", "Bearer " + SECRET_BEARER).header("Cookie", SECRET_COOKIE);
            r.body = new byte[bodyBytes];
            Arrays.fill(r.body, (byte) 'x');
            if (bodyBytes > EnvelopeBuilder.MAX_BODY_BYTES) {
                r.bodyTooLarge = true;
            }
            return r;
        }
    }
}
