package br.com.ebees.sentomaru.verifier.spring;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;

/**
 * As claims do principal que o CONSUMIDOR já autenticou (nunca um token cru). O padrão lê {@code getUserPrincipal()} e, com Spring
 * Security OAuth2 Resource Server, os atributos do JWT. Devolve {@code null} quando não há sessão autenticada.
 */
@FunctionalInterface
public interface SentomaruClaimsProvider {
    Map<String, String> claims(HttpServletRequest request);
}
