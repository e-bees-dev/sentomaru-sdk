package br.com.ebees.sentomaru.verifier.core;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Plano 46 / W-B02 (#601) + W-B10 + W-B15 (#607):
 * Shield Web non-PII device/reference helpers, per-operation fail-open/fail-closed resilience,
 * and thread-safe context-aware sliding-window rate limiting for Java backends.
 */
public final class WebShieldSupport {

    private WebShieldSupport() {
    }

    /** Deterministic non-PII web device identifier (web-&lt;32 hex&gt;), the .NET form: blank falls back, '|' becomes '_', nothing is trimmed. */
    public static String webDeviceId(String tenantPart, String userPart, String browserClass) {
        String t = idPart(tenantPart, "-");
        String u = idPart(userPart, "-");
        String b = idPart(browserClass, "web");
        byte[] digest = sha256((t + "|" + u + "|" + b).getBytes(StandardCharsets.UTF_8));
        return "web-" + toHex(digest).substring(0, 32);
    }

    /**
     * The .NET {@code SentomaruWebPseudonym.Derive}: 43 base64url characters of HMAC-SHA256 over {@code domain|part|part}, so raw
     * session/account handles never leave the host backend.
     */
    public static String pseudonymizeRef(String hmacKey, String domain, String... parts) {
        if (hmacKey == null || hmacKey.isBlank() || domain == null || domain.isBlank() || parts == null || parts.length == 0) {
            throw new IllegalArgumentException("hmacKey, domain and at least one part are required");
        }
        for (String part : parts) {
            Objects.requireNonNull(part, "part");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] out = mac.doFinal((domain + "|" + String.join("|", parts)).getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(out);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }

    /** OWASP A10:2025 per-operation resilience resolver ("fail-closed" vs default "fail-open"). */
    public static boolean isFailClosed(Map<String, String> operationResilience, String operation) {
        if (operationResilience == null || operation == null) {
            return false;
        }
        return "fail-closed".equalsIgnoreCase(operationResilience.get(operation));
    }

    public record RateLimitDecision(
            boolean allowed,
            boolean wouldBlock,
            String mode,
            int count,
            int limit,
            int retryAfterSeconds) {
    }

    /** Thread-safe sliding-window rate limiter keyed by (tenant, subject, session, operation). */
    /**
     * Sliding-window limiter keyed by (tenant, subject, session, operation). Bounded: at most {@link #MAX_KEYS} live keys (a new key
     * over the cap is answered as would-block and never stored), expired buckets are swept when the cap is reached, and the key is a
     * SHA-256 of the four parts, so no raw subject or session id stays in memory. In-process only.
     */
    public static final class ContextRateLimiter {
        public static final int MAX_KEYS = 100_000;
        int maxKeys = MAX_KEYS;
        private final int limit;
        private final Duration window;
        private final String mode;
        private final Clock clock;
        private final Map<String, Deque<Instant>> buckets = new HashMap<>();

        public ContextRateLimiter(int limit, Duration window, String mode, Clock clock) {
            this.limit = Math.max(1, limit);
            this.window = (window == null || window.isNegative() || window.isZero()) ? Duration.ofMinutes(1) : window;
            this.mode = "enforce".equalsIgnoreCase(mode) ? "enforce" : "observe";
            this.clock = clock == null ? Clock.systemUTC() : clock;
        }

        public synchronized RateLimitDecision check(String tenant, String subject, String session, String operation) {
            String key = toHex(sha256((cleanSegment(tenant, "-") + "|" + cleanSegment(subject, "-") + "|"
                    + cleanSegment(session, "-") + "|" + cleanSegment(operation, "-")).getBytes(StandardCharsets.UTF_8)));
            Instant now = clock.instant();
            Instant cutoff = now.minus(window);
            Deque<Instant> hits = buckets.get(key);
            if (hits == null) {
                if (buckets.size() >= maxKeys) {
                    buckets.values().removeIf(b -> b.isEmpty() || !b.peekLast().isAfter(cutoff));
                }
                if (buckets.size() >= maxKeys) {
                    int retryFull = (int) Math.max(1L, (window.toMillis() + 999L) / 1000L);
                    return new RateLimitDecision("observe".equals(mode), true, mode, 0, limit, retryFull);
                }
                hits = new ArrayDeque<>();
                buckets.put(key, hits);
            }
            while (!hits.isEmpty() && !hits.peekFirst().isAfter(cutoff)) {
                hits.pollFirst();
            }
            boolean wouldBlock = hits.size() >= limit;
            if (!wouldBlock) {
                hits.addLast(now);
            }
            int retry = 0;
            if (wouldBlock && !hits.isEmpty()) {
                long millis = Duration.between(now, hits.peekFirst().plus(window)).toMillis();
                retry = (int) Math.max(1L, (millis + 999L) / 1000L);
            }
            boolean allowed = "observe".equals(mode) || !wouldBlock;
            return new RateLimitDecision(allowed, wouldBlock, mode, hits.size(), limit, retry);
        }

        /** Live keys (tests). */
        public synchronized int keyCount() {
            return buckets.size();
        }

        synchronized boolean holdsRawKey(String fragment) {
            return buckets.keySet().stream().anyMatch(k -> k.contains(fragment));
        }
    }

    private static String idPart(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.replace('|', '_');
    }

    private static String cleanSegment(String value, String fallback) {
        if (value == null) {
            return fallback;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? fallback : trimmed.replace('|', '_');
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }
}
