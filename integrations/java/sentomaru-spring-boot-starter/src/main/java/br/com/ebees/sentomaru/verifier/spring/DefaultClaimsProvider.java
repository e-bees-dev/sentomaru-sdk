package br.com.ebees.sentomaru.verifier.spring;

import jakarta.servlet.http.HttpServletRequest;
import java.security.Principal;
import java.util.HashMap;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.util.ClassUtils;

/** Claims do {@code Principal} da requisição e, se o Spring Security estiver presente, do JWT já validado. */
final class DefaultClaimsProvider implements SentomaruClaimsProvider {
    private static final boolean SECURITY_PRESENT = ClassUtils.isPresent(
        "org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken",
        DefaultClaimsProvider.class.getClassLoader());

    @Override
    public Map<String, String> claims(HttpServletRequest request) {
        Principal principal = request.getUserPrincipal();
        if (principal == null) {
            return null;
        }
        Map<String, String> claims = new HashMap<>();
        if (SECURITY_PRESENT) {
            if (!SecurityClaims.authenticated(principal)) {
                return null;
            }
            SecurityClaims.addJwtClaims(principal, claims);
        }
        if (principal.getName() != null && !principal.getName().isEmpty()) {
            claims.putIfAbsent("sub", principal.getName());
        }
        return claims;
    }

    /** Isolada para o JVM só carregar as classes do Spring Security quando elas existem. */
    private static final class SecurityClaims {
        static boolean authenticated(Principal principal) {
            return !(principal instanceof Authentication authentication) || authentication.isAuthenticated();
        }

        static void addJwtClaims(Principal principal, Map<String, String> claims) {
            if (principal instanceof JwtAuthenticationToken jwt) {
                jwt.getTokenAttributes().forEach((name, value) -> {
                    if (value instanceof CharSequence || value instanceof Number || value instanceof Boolean) {
                        claims.put(name, String.valueOf(value));
                    }
                });
            }
        }
    }
}
