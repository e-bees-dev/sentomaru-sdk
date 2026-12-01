package br.com.ebees.sentomaru.verifier.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A decisão de projeto central do Spring: a rota anotada vê o principal que o Spring Security JÁ autenticou (JWT de um Resource Server),
 * porque o interceptor roda no DispatcherServlet, depois de toda a cadeia de filtros.
 */
@SpringBootTest(classes = {TestApp.class, SecurityChainTest.Security.class}, properties = {
    "sentomaru.environment=development",
    "sentomaru.public-base-url=https://consumer.example",
    "sentomaru.org=org-a", "sentomaru.app=app-a", "sentomaru.env=hml",
    "sentomaru.workload-token=synthetic-workload-token-for-tests",
    "sentomaru.token-binding-idp-issuer=https://idp.example"
})
@AutoConfigureMockMvc
class SecurityChainTest {
    static final FakeSentomaru SENTOMARU = new FakeSentomaru();

    @TestConfiguration
    @EnableWebSecurity
    static class Security {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.csrf(csrf -> csrf.disable()).authorizeHttpRequests(a -> a.anyRequest().authenticated())
                .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()));
            return http.build();
        }

        @Bean
        JwtDecoder jwtDecoder() {
            return token -> {
                throw new IllegalStateException("o teste injeta o JWT já validado");
            };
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

    // O MockMvc do Boot já traz a cadeia do Spring Security e os filtros registrados (inclusive o de captura do corpo).
    @Autowired
    MockMvc mvc;

    @BeforeEach
    void setUp() {
        SENTOMARU.reset();
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder signed() {
        return post("/api/ops").contentType("application/json").content("{}".getBytes(StandardCharsets.UTF_8))
            .header("Signature-Input", "sig1=(\"@method\");created=1").header("Signature", "sig1=:AAAA:");
    }

    @Test
    void jwtClaimsReachSentomaruAndTheTokenBindingHashIsComputed() throws Exception {
        mvc.perform(signed().with(jwt().jwt(j -> j.subject("user-1").claim("tenant", "tenant-1").claim("sid", "session-1"))))
            .andExpect(status().isOk());
        var body = SENTOMARU.seen.get(0).body();
        assertEquals("user-1", body.get("context").get("subject").asText());
        assertEquals("tenant-1", body.get("context").get("tenant").asText());
        assertEquals(br.com.ebees.sentomaru.verifier.core.TokenBinding.compute("org-a", "app-a", "https://idp.example", "user-1", "session-1"),
            body.get("externalTokenBindingHash").asText());
        assertEquals(false, body.toString().contains("session-1"), "o identificador do token não vai ao Sentomaru, só o hash");
    }

    @Test
    void unauthenticatedRequestNeverReachesTheInterceptor() throws Exception {
        mvc.perform(signed()).andExpect(status().isUnauthorized());
        assertEquals(0, SENTOMARU.seen.size());
    }

    @Test
    void jwtWithoutTenantIsCallerContextMissing() throws Exception {
        mvc.perform(signed().with(jwt().jwt(j -> j.subject("user-1")))).andExpect(status().isForbidden())
            .andExpect(jsonPath("$.code").value("caller-context-missing"));
        assertEquals(0, SENTOMARU.seen.size());
    }
}
