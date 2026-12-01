package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.ChallengeHandler;
import br.com.ebees.sentomaru.verifier.core.Decision;
import br.com.ebees.sentomaru.verifier.core.Route;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** Aplicação de teste: uma rota protegida, uma Observe, uma sem anotação. */
@Configuration
@EnableAutoConfiguration
class TestApp {
    @RestController
    static class Ops {
        @PostMapping("/api/ops")
        @SentomaruIntegrity("submit")
        Map<String, Object> submit(HttpServletRequest request) throws IOException {
            // O controller lê o corpo DEPOIS do Sentomaru e recebe os mesmos bytes.
            byte[] body = request.getInputStream().readAllBytes();
            Decision d = (Decision) request.getAttribute(SentomaruInterceptor.DECISION_ATTRIBUTE);
            return Map.of("length", body.length, "text", new String(body, StandardCharsets.ISO_8859_1), "reason", d.reason().value());
        }

        @PostMapping("/api/caf\u00e9")
        @SentomaruIntegrity("utf8-path")
        Map<String, Object> utf8Path() {
            return Map.of("ok", true);
        }

        @PostMapping("/api/replayable")
        @SentomaruIntegrity(value = "replayable", allowOperationReplay = true)
        Map<String, Object> replayable() {
            return Map.of("ok", true);
        }

        @PostMapping("/api/observe")
        @SentomaruIntegrity(value = "observe-op", assuranceLevel = Route.AssuranceLevel.OBSERVE)
        Map<String, Object> observe() {
            return Map.of("ran", true);
        }

        @PostMapping("/api/status/{code}")
        @SentomaruIntegrity("status-op")
        org.springframework.http.ResponseEntity<Map<String, Object>> status(@org.springframework.web.bind.annotation.PathVariable int code) {
            return org.springframework.http.ResponseEntity.status(code).body(Map.of("code", code));
        }

        @PostMapping("/api/boom")
        @SentomaruIntegrity("boom-op")
        Map<String, Object> boom() {
            throw new IllegalStateException("efeito falhou");
        }

        @PostMapping("/api/plain")
        Map<String, Object> plain() {
            return Map.of("plain", true);
        }
    }

    @Bean
    ChallengeHandler stepUpHook() {
        return context -> context.reasonCodes().contains("proceed-me") ? ChallengeHandler.Decision.PROCEED : ChallengeHandler.Decision.REFUSE;
    }
}
