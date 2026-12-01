package br.com.ebees.sentomaru.verifier.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;

/**
 * E-06: {@code hex(SHA-256("{org}:{app}:{idpIssuer}:{sub}:{tokenIdentifier}"))}; nulo se qualquer parte for vazia (um identificador vazio
 * tornaria o hash estável por usuário). O token, o {@code sub} e o identificador nunca vão ao Sentomaru.
 */
public final class TokenBinding {
    private TokenBinding() {
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    public static String compute(String org, String app, String idpIssuer, String sub, String tokenIdentifier) {
        if (blank(org) || blank(app) || blank(idpIssuer) || blank(sub) || blank(tokenIdentifier)) {
            return null;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest((org + ":" + app + ":" + idpIssuer + ":" + sub + ":" + tokenIdentifier).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandatory in every JDK", e);
        }
    }

    /**
     * O hash da requisição a partir das claims do principal JÁ autenticado ({@code sub}; {@code sid}, senão {@code jti}), ou
     * {@code null} se a ligação está desligada ou falta claim. Nulo numa concessão ligada é recusado pelo servidor (falha fechada).
     */
    public static String forClaims(SentomaruConfig config, Map<String, String> claims) {
        if (config.tokenBindingIdpIssuer() == null || claims == null) {
            return null;
        }
        String sub = claims.get("sub");
        String tokenId = claims.get("sid") != null && !claims.get("sid").isEmpty() ? claims.get("sid") : claims.get("jti");
        return compute(config.org(), config.app(), config.tokenBindingIdpIssuer(), sub, tokenId);
    }
}
