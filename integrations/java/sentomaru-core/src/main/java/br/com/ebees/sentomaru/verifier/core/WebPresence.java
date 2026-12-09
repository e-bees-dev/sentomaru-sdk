package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Plano 46 / W-B02 (paridade com o Sentomaru.AspNetCore): o lado do consumidor da presença transacional web (#626), a conferência offline do
 * recibo de presença (#636) e os sinais DBSC da renovação (#603). O pacote só repassa: monta os corpos no formato que as rotas aceitam e confere as
 * respostas contra o contrato. A asserção WebAuthn quem confere é o servidor Sentomaru. A única verificação de assinatura aqui é a do RECIBO que o
 * servidor emitiu, com a chave pública do Trust já publicada (ECDSA P-256, IEEE P1363), pela JCA do próprio JDK, sem segredo nenhum.
 */
public final class WebPresence {
    public static final String RECEIPT_SCHEMA = "sentomaru-web-presence-receipt/2";

    private static final Pattern REF = Pattern.compile("\\A[A-Za-z0-9._:-]{1,128}\\z");
    private static final Pattern OPERATION = Pattern.compile("\\A[a-z0-9._-]{1,64}\\z");
    private static final Pattern ORIGIN = Pattern.compile("\\Ahttps://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?\\z");
    private static final Pattern B64URL = Pattern.compile("\\A[A-Za-z0-9_-]+\\z");
    private static final Pattern SCOPE = Pattern.compile("\\A[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}\\z");
    private static final Pattern RP_ID = Pattern.compile(
        "\\A(?=.{1,253}\\z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\\z");
    private static final Pattern KEY_ID = Pattern.compile("\\A[a-z0-9][a-z0-9.-]{0,79}\\z");
    private static final Map<String, String> DBSC_IDS = Map.of(
        "WEB_DBSC_BINDING_DOWNGRADE", "dbscBindingDowngrade", "WEB_DBSC_SESSION_HIJACK", "dbscSessionHijack");

    private WebPresence() {
    }

    /** Corpo de {@code POST web/presence-credentials}: a cerimônia de criação mais as origens do PRÓPRIO backend (nunca da página). */
    public record Registration(String subjectRef, String rpId, List<String> origins, String clientDataJson, String attestationObject,
                               String credentialId) {
    }

    /** O membro {@code presence} da avaliação web v2. Monte com {@link #buildAssertion}, que dá {@code null} para um membro que o servidor recusaria. */
    @JsonInclude(JsonInclude.Include.ALWAYS)
    public record Assertion(String subjectRef, String operationId, String payloadDigest, String nonce, String credentialId, List<String> origins,
                            String clientDataJson, String authenticatorData, String signature) {
    }

    /** subjectRef e operationId: {@code [A-Za-z0-9._:-]}, 1 a 128. */
    public static boolean isValidRef(String value) {
        return value != null && REF.matcher(value).matches();
    }

    /** operation: {@code [a-z0-9._-]}, 1 a 64. */
    public static boolean isValidOperation(String value) {
        return value != null && OPERATION.matcher(value).matches();
    }

    /** base64url sem preenchimento, exatamente {@code length} bytes, e canônico (bits baixos do último caractere zerados). */
    public static boolean canonicalBase64Url(String text, int length) {
        if (text == null || text.length() != chars(length) || !B64URL.matcher(text).matches()) {
            return false;
        }
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(text);
            return bytes.length == length && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** SHA-256 dos bytes exatos que o backend executa, em base64url: o {@code payloadDigest} do desafio e da asserção. */
    public static String payloadDigest(byte[] payload) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(payload));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponível", e);
        }
    }

    /** As origens do backend: 1 a 4, {@code https://host[:porta]}, sem repetir. */
    public static boolean validOrigins(List<String> origins) {
        return origins != null && origins.size() >= 1 && origins.size() <= 4
            && origins.stream().allMatch(o -> o != null && ORIGIN.matcher(o).matches()) && new HashSet<>(origins).size() == origins.size();
    }

    /** O corpo de registro está no formato que a rota aceita (a rota limita os bytes decodificados). */
    public static boolean validRegistration(Registration r) {
        return r != null && isValidRef(r.subjectRef()) && r.rpId() != null && !r.rpId().isEmpty() && r.rpId().length() <= 253 && validOrigins(r.origins())
            && b64(r.clientDataJson(), chars(4096)) && b64(r.attestationObject(), chars(8192)) && b64(r.credentialId(), chars(1023));
    }

    /** O membro {@code presence}, ou {@code null} quando algum membro está fora do formato que a rota de avaliação aceita (nada é enviado). */
    public static Assertion buildAssertion(String subjectRef, String operationId, String payloadDigest, String nonce, String credentialId,
                                           List<String> origins, String clientDataJson, String authenticatorData, String signature) {
        if (!canonicalBase64Url(payloadDigest, 32) || !canonicalBase64Url(nonce, 16) || !validOrigins(origins) || !b64(credentialId, chars(1023))
            || !b64(clientDataJson, chars(4096)) || !b64(authenticatorData, chars(1024)) || !b64(signature, chars(1024))) {
            return null;
        }
        if (!isValidRef(subjectRef) || !isValidRef(operationId)) {
            return null;
        }
        return new Assertion(subjectRef, operationId, payloadDigest, nonce, credentialId, List.copyOf(origins), clientDataJson, authenticatorData,
            signature);
    }

    /**
     * Os bytes que a chave do Trust assinou (contracts/web/web-presence-v1.md seção 6.1): schema, scope, subjectRef, operation, operationId,
     * payloadDigest, nonce, credentialIdSha256, {@code uv}/{@code up}, rpId, verifiedAt (segundos Unix em decimal) e keyId, unidos por LF sem LF
     * final. {@code null} quando o schema não é a v2 ou um membro está fora do formato.
     */
    public static byte[] receiptMessage(JsonNode r) {
        if (r == null || !r.isObject()) {
            return null;
        }
        String schema = text(r, "schema");
        String scope = text(r, "scope");
        String subjectRef = text(r, "subjectRef");
        String operation = text(r, "operation");
        String operationId = text(r, "operationId");
        String payloadDigest = text(r, "payloadDigest");
        String nonce = text(r, "nonce");
        String credential = text(r, "credentialIdSha256");
        String rpId = text(r, "rpId");
        String keyId = text(r, "keyId");
        JsonNode uv = r.get("userVerified");
        JsonNode at = r.get("verifiedAt");
        if (!RECEIPT_SCHEMA.equals(schema) || scope == null || !SCOPE.matcher(scope).matches() || !isValidRef(subjectRef) || !isValidOperation(operation)
            || !isValidRef(operationId) || !canonicalBase64Url(payloadDigest, 32) || !canonicalBase64Url(nonce, 16) || !canonicalBase64Url(credential, 32)
            || uv == null || !uv.isBoolean() || rpId == null || !RP_ID.matcher(rpId).matches() || keyId == null || !KEY_ID.matcher(keyId).matches()
            || at == null || !at.isIntegralNumber() || !at.canConvertToLong() || at.longValue() < 0) {
            return null;
        }
        return String.join("\n", schema, scope, subjectRef, operation, operationId, payloadDigest, nonce, credential, uv.booleanValue() ? "uv" : "up",
            rpId, Long.toString(at.longValue()), keyId).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Conferência offline do recibo com o PEM da chave pública do Trust do {@code keyId} dele ({@code /.well-known/sentomaru-trust-keys/keys/{keyId}.pub}):
     * ECDSA P-256 SHA-256, assinatura IEEE P1363 (64 bytes, base64url canônico) sobre {@link #receiptMessage}. Falso para qualquer outra coisa; nunca lança.
     * Prova que o servidor Sentomaru emitiu o recibo, não que é recente nem desta operação: compare {@code verifiedAt} com a sua janela e use
     * {@link #receiptMatches}.
     */
    public static boolean verifyReceipt(JsonNode receipt, String publicKeyPem) {
        byte[] message = receiptMessage(receipt);
        String signature = receipt == null ? null : text(receipt, "signature");
        if (message == null || !canonicalBase64Url(signature, 64)) {
            return false;
        }
        PublicKey key = p256(publicKeyPem);
        if (key == null) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(Base64.getUrlDecoder().decode(signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    /** A mesma conferência com um conjunto de chaves publicadas: {@code publishedPem} dá o PEM de um nome (ou {@code null}); só confere a chave que o recibo nomeia. */
    public static boolean verifyReceipt(JsonNode receipt, Function<String, String> publishedPem) {
        String keyId = receipt == null ? null : text(receipt, "keyId");
        if (publishedPem == null || keyId == null || !KEY_ID.matcher(keyId).matches()) {
            return false;
        }
        String pem;
        try {
            pem = publishedPem.apply(keyId);
        } catch (RuntimeException e) {
            return false;
        }
        return pem != null && verifyReceipt(receipt, pem);
    }

    /** O recibo é deste escopo ({@code org/app/env}), conta, operação, id e resumo (comparação exata). Sozinho não prova nada. */
    public static boolean receiptMatches(JsonNode receipt, String scope, String subjectRef, String operation, String operationId, String payloadDigest) {
        return receipt != null && eq(text(receipt, "scope"), scope) && eq(text(receipt, "subjectRef"), subjectRef) && eq(text(receipt, "operation"), operation)
            && eq(text(receipt, "operationId"), operationId) && eq(text(receipt, "payloadDigest"), payloadDigest);
    }

    /** Os dois sinais DBSC de uma resposta de {@code web/dbsc/refreshes}, como pares {@code signalId}/{@code state} (nada com a chave do servidor desligada). */
    public static List<Map<String, String>> dbscSignalPairs(JsonNode refresh) {
        List<Map<String, String>> out = new ArrayList<>();
        JsonNode signals = refresh == null ? null : refresh.get("signals");
        if (signals == null || !signals.isArray()) {
            return out;
        }
        for (JsonNode s : signals) {
            String id = text(s, "signalId");
            String state = text(s, "state");
            if (id != null && state != null && DBSC_IDS.containsKey(id)) {
                Map<String, String> pair = new LinkedHashMap<>();
                pair.put("signalId", id);
                pair.put("state", state);
                out.add(pair);
            }
        }
        return out;
    }

    /** Os sinais DBSC para o {@code webSignals} do Fraud (contrato v1.3): DETECTED é true, NOT_DETECTED false, UNKNOWN ou ausente fica de fora. */
    public static Map<String, Object> dbscWebSignals(JsonNode refresh) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map<String, String> pair : dbscSignalPairs(refresh)) {
            String member = DBSC_IDS.get(pair.get("signalId"));
            if ("DETECTED".equals(pair.get("state"))) {
                out.put(member, true);
            } else if ("NOT_DETECTED".equals(pair.get("state"))) {
                out.put(member, false);
            }
        }
        return out.isEmpty() ? null : out;
    }

    private static PublicKey p256(String pem) {
        if (pem == null) {
            return null;
        }
        String body = pem.trim();
        String head = "-----BEGIN PUBLIC KEY-----";
        String tail = "-----END PUBLIC KEY-----";
        if (!body.startsWith(head) || !body.endsWith(tail)) {
            return null;
        }
        try {
            byte[] der = Base64.getMimeDecoder().decode(body.substring(head.length(), body.length() - tail.length()));
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
            if (!(key instanceof ECPublicKey ec)) {
                return null;
            }
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec p256 = params.getParameterSpec(ECParameterSpec.class);
            ECParameterSpec given = ec.getParams();
            return given.getCurve().equals(p256.getCurve()) && given.getGenerator().equals(p256.getGenerator()) && given.getOrder().equals(p256.getOrder())
                && BigInteger.valueOf(given.getCofactor()).equals(BigInteger.valueOf(p256.getCofactor())) ? key : null;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return null;
        }
    }

    private static String text(JsonNode node, String name) {
        JsonNode v = node == null ? null : node.get(name);
        return v != null && v.isTextual() ? v.textValue() : null;
    }

    private static boolean eq(String a, String b) {
        return a != null && a.equals(b);
    }

    private static int chars(int bytes) {
        return (bytes * 4 + 2) / 3;
    }

    private static boolean b64(String text, int maxChars) {
        return text != null && !text.isEmpty() && text.length() <= maxChars && B64URL.matcher(text).matches() && text.length() % 4 != 1;
    }
}
