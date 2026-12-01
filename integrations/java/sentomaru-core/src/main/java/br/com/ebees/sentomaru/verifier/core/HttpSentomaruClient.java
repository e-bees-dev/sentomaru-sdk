package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Cliente HTTP do serviço privado do Sentomaru, sobre {@code java.net.http}. Redirecionamentos são recusados: o token de workload nunca
 * segue um {@code Location}. Toda exceção vira falha tipada (503 transitória, 500 inesperada), nunca um allow.
 */
public final class HttpSentomaruClient implements SentomaruClient {
    static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private static final Pattern UUID_TEXT = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern OPERATION_ID = Pattern.compile("^[A-Za-z0-9-]{16,64}$");
    private static final String NIL_UUID = "00000000-0000-0000-0000-000000000000";
    private static final Map<Integer, String> STATUS_CODES = Map.of(
        400, "request-format", 401, "workload-required", 403, "workload-scope", 404, "route-format", 409, "replay",
        422, "hardware-not-proven", 429, "rate-limited", 503, "store-unavailable");

    private final SentomaruConfig config;
    private final SentomaruLogger log;
    private final HttpClient http;

    public HttpSentomaruClient(SentomaruConfig config) {
        this(config, HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofMillis(config.timeoutMs()))
            .build());
    }

    /** Para testes e para quem já tem um {@link HttpClient} (pool, proxy, TLS próprios). Deve recusar redirecionamentos. */
    public HttpSentomaruClient(SentomaruConfig config, HttpClient http) {
        if (config.baseAddress() == null) {
            throw new IllegalArgumentException("baseAddress is required to build the client (enabled=false has no client)");
        }
        this.config = config;
        this.log = config.logger();
        this.http = http;
    }

    // ---- chamadas ----

    @Override
    public ClientResult<EvaluationResponse> evaluate(EvaluationRequest request) {
        return call("evaluations", request, config.timeoutMs(), body -> {
            JsonNode node = parse(body);
            if (node == null || !node.isObject() || !text(node, "proofStatus") || !text(node, "policyStatus") || !text(node, "recommendedAction")) {
                return null;
            }
            return convert(node, EvaluationResponse.class);
        }, 500, "internal-error");
    }

    @Override
    public ClientResult<Enrollment.ChallengeResponse> issueChallenge(Enrollment.ChallengeRequest request) {
        return call("challenges", request, config.timeoutMs(), body -> {
            Enrollment.ChallengeResponse v = shaped(body, Enrollment.ChallengeResponse.class);
            return v != null && (notBlank(v.challenge()) || notBlank(v.attestationChallenge()) || isUuid(v.challengeId())) ? v : null;
        }, 502, "invalid-response");
    }

    @Override
    public ClientResult<Enrollment.EnrollmentResponse> completeEnrollment(Enrollment.Envelope envelope) {
        return call("installations", envelope, config.enrollmentTimeoutMs(), body -> {
            Enrollment.EnrollmentResponse v = shaped(body, Enrollment.EnrollmentResponse.class);
            boolean valid = v != null && isUuid(v.installationId()) && isUuid(v.sessionId()) && isUuid(v.keyId()) && notBlank(v.hardwareStatus())
                && ("notEvaluated".equals(v.attestationStatus()) || "verified".equals(v.attestationStatus()) || "untrusted".equals(v.attestationStatus()));
            return valid ? v : null;
        }, 502, "invalid-response");
    }

    @Override
    public ClientResult<Enrollment.RenewalResponse> renewSession(Enrollment.Envelope envelope) {
        return call("sessions", envelope, config.timeoutMs(), body -> {
            Enrollment.RenewalResponse v = shaped(body, Enrollment.RenewalResponse.class);
            boolean valid = v != null && isUuid(v.installationId()) && isUuid(v.keyId()) && isUuid(v.sessionId())
                && v.ttlSeconds() != null && v.ttlSeconds() >= 1 && v.ttlSeconds() <= 86_400;
            return valid ? v : null;
        }, 502, "invalid-response");
    }

    @Override
    public ClientResult<Enrollment.ReattestationChallengeResponse> issueReattestationChallenge(Enrollment.Envelope envelope) {
        return call("reattestations/challenges", envelope, config.timeoutMs(), body -> {
            Enrollment.ReattestationChallengeResponse v = shaped(body, Enrollment.ReattestationChallengeResponse.class);
            return v != null && isUuid(v.challengeId()) && notBlank(v.attestationChallenge()) ? v : null;
        }, 502, "invalid-response");
    }

    @Override
    public ClientResult<Enrollment.ReattestationResponse> reattest(Enrollment.Envelope envelope) {
        return call("reattestations", envelope, config.timeoutMs(), body -> {
            Enrollment.ReattestationResponse v = shaped(body, Enrollment.ReattestationResponse.class);
            return v != null && isUuid(v.installationId()) && isUuid(v.challengeId()) ? v : null;
        }, 502, "invalid-response");
    }

    /** Prazo próprio da liberação (não o da configuração): ela roda quando a operação já falhou e não pode atrasar a resposta de erro. */
    public static final long RELEASE_TIMEOUT_MS = 5_000;

    @Override
    public ClientResult<Boolean> releaseOperation(String installationId, String operationId) {
        // O id vai no caminho: só UUID e o alfabeto do id de operação (16-64 [A-Za-z0-9-]) entram, nunca texto livre.
        if (!isUuid(installationId) || operationId == null || !OPERATION_ID.matcher(operationId).matches()) {
            return ClientResult.failure(400, "request-format");
        }
        return call("installations/" + installationId + "/operations/" + operationId + "/release", null, RELEASE_TIMEOUT_MS,
            body -> Boolean.TRUE, 500, "internal-error");
    }

    // ---- mecanismo ----

    /**
     * Uma chamada. {@code shape} devolve o valor tipado ou {@code null} se a resposta 2xx está fora do contrato; nesse caso a falha é
     * {@code invalidStatus}/{@code invalidCode}.
     */
    private <T> ClientResult<T> call(String endpoint, Object payload, long timeoutMs, Function<byte[], T> shape, int invalidStatus,
                                     String invalidCode) {
        try {
            // payload nulo: POST sem corpo (a liberação não leva corpo).
            byte[] body = payload == null ? null : JSON.writeValueAsBytes(payload);
            URI uri = URI.create(config.baseAddress().getScheme() + "://" + config.baseAddress().getRawAuthority() + config.scopedPath(endpoint));
            HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofMillis(timeoutMs))
                .header("Authorization", "Bearer " + config.workloadToken())
                .header("Accept", "application/json")
                .POST(body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
            if (body != null) {
                builder.header("Content-Type", "application/json");
            }
            HttpRequest request = builder.build();
            HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = response.body()) {
                byte[] bytes = readBounded(in);
                int status = response.statusCode();
                if (status >= 200 && status < 300) {
                    T value = bytes == null ? null : shape.apply(bytes);
                    if (value == null) {
                        log.error("Resposta inválida do Sentomaru em " + endpoint + " (campos ausentes ou fora do contrato).");
                        return ClientResult.failure(invalidStatus, invalidCode);
                    }
                    return ClientResult.success(value, status);
                }
                return errorOf(status, bytes, response.headers().firstValue("Retry-After").orElse(null));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Sentomaru interrompido em " + endpoint + ".");
            return ClientResult.failure(503, "store-unavailable");
        } catch (IOException e) {
            // Prazo, conexão recusada, TLS, resposta grande demais: indisponibilidade transitória.
            log.warn("Sentomaru indisponível em " + endpoint + ": " + e.getClass().getSimpleName());
            return ClientResult.failure(503, "store-unavailable");
        } catch (RuntimeException e) {
            log.error("Erro inesperado em " + endpoint + ": " + e.getClass().getSimpleName());
            return ClientResult.failure(500, "internal-error");
        }
    }

    private static byte[] readBounded(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) > 0) {
            out.write(buffer, 0, read);
            if (out.size() > MAX_RESPONSE_BYTES) {
                throw new IOException("response too large");
            }
        }
        return out.toByteArray();
    }

    private static <T> ClientResult<T> errorOf(int status, byte[] body, String retryAfter) {
        String code = null;
        String reason = null;
        JsonNode node = body == null ? null : parse(body);
        if (node != null && node.isObject() && text(node, "code")) {
            code = node.get("code").asText();
            reason = node.hasNonNull("attestationReason") && node.get("attestationReason").isTextual() ? node.get("attestationReason").asText() : null;
        }
        return ClientResult.failure(status, code != null ? code : STATUS_CODES.getOrDefault(status, "internal-error"), reason,
            parseRetryAfter(retryAfter, ZonedDateTime.now()));
    }

    /** {@code Retry-After} em segundos (delta ou data HTTP), 1..86400; {@code null} se ausente, passado ou ilegível. */
    static Integer parseRetryAfter(String value, ZonedDateTime now) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String text = value.trim();
        double seconds;
        if (text.matches("^\\d{1,12}$")) {
            seconds = Double.parseDouble(text);
        } else {
            try {
                ZonedDateTime at = ZonedDateTime.parse(text, DateTimeFormatter.RFC_1123_DATE_TIME.withLocale(Locale.ROOT));
                seconds = Duration.between(now, at).toMillis() / 1000.0;
            } catch (DateTimeParseException e) {
                return null;
            }
        }
        if (!(seconds >= 0)) {
            return null;
        }
        return (int) Math.min(86_400, Math.max(1, Math.ceil(seconds)));
    }

    // ---- JSON ----

    private static JsonNode parse(byte[] body) {
        try {
            return JSON.readTree(new String(body, StandardCharsets.UTF_8));
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private static boolean text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v != null && v.isTextual() && !v.asText().isBlank();
    }

    private static <T> T convert(JsonNode node, Class<T> type) {
        try {
            return JSON.treeToValue(node, type);
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private static <T> T shaped(byte[] body, Class<T> type) {
        JsonNode node = parse(body);
        return node == null || !node.isObject() ? null : convert(node, type);
    }

    private static boolean notBlank(String v) {
        return v != null && !v.isBlank();
    }

    private static boolean isUuid(String v) {
        return v != null && UUID_TEXT.matcher(v).matches() && !NIL_UUID.equals(v);
    }
}
