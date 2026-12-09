package br.com.ebees.sentomaru.verifier.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebShieldSupportTest {

    @Test
    void webDeviceIdAndPseudonymizeRefAreDeterministicAndNonPii() {
        String d1 = WebShieldSupport.webDeviceId("t1", "u1", "chrome");
        String d2 = WebShieldSupport.webDeviceId("t1", "u1", "chrome");
        assertEquals(d1, d2);
        assertTrue(d1.startsWith("web-"));
        assertFalse(d1.contains("u1"));

        String ref = WebShieldSupport.pseudonymizeRef("secret", "session", "raw-sid");
        assertEquals(43, ref.length());
        assertFalse(ref.contains("raw-sid"));
        assertTrue(WebShieldSupport.isFailClosed(Map.of("pix_transfer", "fail-closed"), "pix_transfer"));
        assertFalse(WebShieldSupport.isFailClosed(Map.of("pix_transfer", "fail-closed"), "web_session"));
    }

    @Test
    void contextRateLimiterSupportsObserveAndEnforce() {
        Clock fixed = Clock.fixed(Instant.parse("2026-12-06T19:00:00Z"), ZoneOffset.UTC);

        WebShieldSupport.ContextRateLimiter observe = new WebShieldSupport.ContextRateLimiter(1, Duration.ofSeconds(10), "observe", fixed);
        assertTrue(observe.check("t1", "u1", "s1", "pix").allowed());
        WebShieldSupport.RateLimitDecision obs2 = observe.check("t1", "u1", "s1", "pix");
        assertTrue(obs2.allowed());
        assertTrue(obs2.wouldBlock());

        WebShieldSupport.ContextRateLimiter enforce = new WebShieldSupport.ContextRateLimiter(1, Duration.ofSeconds(10), "enforce", fixed);
        assertTrue(enforce.check("t1", "u1", "s1", "pix").allowed());
        WebShieldSupport.RateLimitDecision enf2 = enforce.check("t1", "u1", "s1", "pix");
        assertFalse(enf2.allowed());
        assertTrue(enf2.retryAfterSeconds() >= 1);
    }

    @Test
    void contextRateLimiterIsBoundedHashedAndSwept() {
        Instant[] now = {Instant.parse("2026-12-07T12:00:00Z")};
        Clock moving = new Clock() {
            @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return now[0]; }
        };
        WebShieldSupport.ContextRateLimiter limiter = new WebShieldSupport.ContextRateLimiter(5, Duration.ofSeconds(10), "enforce", moving);
        limiter.maxKeys = 50;
        for (int i = 0; i < 50; i++) {
            assertTrue(limiter.check("t", "u" + i, null, "op").allowed());
        }
        assertEquals(50, limiter.keyCount());
        assertFalse(limiter.holdsRawKey("u1"));
        WebShieldSupport.RateLimitDecision over = limiter.check("t", "new", null, "op");
        assertTrue(over.wouldBlock());
        assertFalse(over.allowed());
        assertEquals(50, limiter.keyCount());
        assertTrue(limiter.check("t", "u0", null, "op").allowed());
        now[0] = now[0].plusSeconds(11);
        assertTrue(limiter.check("t", "new", null, "op").allowed());
        assertEquals(1, limiter.keyCount());
    }
}
