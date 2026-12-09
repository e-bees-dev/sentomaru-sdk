package br.com.ebees.sentomaru.verifier.core;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Monta o {@link ForwardedMessage} a partir da requisição do consumidor. Fidelidade byte a byte: o {@code @target-uri} sai do
 * caminho e da query CRUS (nunca de uma URL reconstruída) e o corpo sai em Base64 dos bytes crus.
 */
public final class EnvelopeBuilder {
    /** Corpo máximo encaminhado para verificação (limite do perfil, 64 KiB). */
    public static final int MAX_BODY_BYTES = 65536;
    public static final String SIGNALS_HEADER = "x-sentomaru-signals";

    /**
     * Únicos cabeçalhos que saem para o Sentomaru. {@code Authorization}, {@code Cookie} e qualquer outro nunca saem.
     */
    public static final Set<String> FORWARDED_HEADERS = Set.of(
        "content-type", "content-length", "content-digest",
        "x-sentomaru-profile", "x-sentomaru-org", "x-sentomaru-app", "x-sentomaru-environment",
        "x-sentomaru-session", "x-sentomaru-operation",
        "signature", "signature-input", "x-sentomaru-signals",
        "x-sentomaru-operation-id", "x-sentomaru-tx-signature",
        // #507: a coordenada que o app declara, repassada como chegou (byte a byte, pode estar coberta pela assinatura) e nunca registrada.
        "x-sentomaru-location");

    // request-target: só caracteres que um cliente correto já envia codificados. Qualquer outro (espaço, não-ASCII, '\', '[', '|', '"',
    // '{', '#') é recusado em vez de normalizado: a prova foi assinada sobre uma forma só e a API não normaliza por nós.
    private static final Pattern RAW_TARGET = Pattern.compile(
        "^/[A-Za-z0-9\\-._~!$&'()*+,;=:@/?]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9\\-._~!$&'()*+,;=:@/?]*)*$");
    private static final Pattern DOT_SEGMENT = Pattern.compile("(^|/)(?:\\.|%2[eE])(?:\\.|%2[eE])?(?=/|$)");
    private static final Pattern HOST = Pattern.compile(
        "^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\\[[0-9A-Fa-f:.]+\\])(?::\\d{1,5})?$");

    private EnvelopeBuilder() {
    }

    /** Ambos {@code Signature} e {@code Signature-Input} presentes e não vazios. A validade é decidida só pelo servidor. */
    public static boolean hasProofHeaders(RequestView request) {
        return present(request, "signature-input") && present(request, "signature");
    }

    private static boolean present(RequestView request, String name) {
        return request.headerValues(name).stream().anyMatch(v -> !v.isBlank());
    }

    /** O par direto é um dos proxies confiáveis (IPv4 mapeado em IPv6 conta como o IPv4). */
    static boolean fromKnownProxy(RequestView request, List<String> knownProxies) {
        if (knownProxies.isEmpty()) {
            return false;
        }
        InetAddress peer = literal(request.remoteAddress());
        if (peer == null) {
            return false;
        }
        for (String proxy : knownProxies) {
            if (peer.equals(literal(proxy))) {
                return true;
            }
        }
        return false;
    }

    private static InetAddress literal(String address) {
        if (address == null || !SentomaruConfig.Builder.isIpLiteral(address.replaceFirst("%.*$", ""))) {
            return null;
        }
        try {
            // Só chega aqui um literal (validado acima): sem consulta ao DNS. O JDK já devolve Inet4Address para ::ffff:a.b.c.d.
            return InetAddress.getByName(address.replaceFirst("%.*$", ""));
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /**
     * {@code @target-uri}, nesta precedência: sobrescrita da rota, {@code publicBaseUrl} da configuração, a própria requisição.
     * {@code X-Forwarded-Proto/Host} só valem quando o par direto está em {@code knownProxies}.
     */
    public static String targetUri(RequestView request, SentomaruConfig config, String publicBaseOverride) throws ForwardFormatException {
        String rawTarget = request.rawTarget() == null ? "" : request.rawTarget();
        String publicBase = publicBaseOverride != null && !publicBaseOverride.isBlank()
            ? publicBaseOverride
            : config.publicBaseUrl() == null ? null : config.publicBaseUrl().toString();
        if (publicBase != null) {
            return underPublicBase(publicBase, rawTarget);
        }
        return fromRequest(request, config.knownProxies(), rawTarget);
    }

    private static String originOf(String scheme, String host, int port) {
        int defaultPort = "https".equals(scheme) ? 443 : 80;
        String hostPart = host.toLowerCase(Locale.ROOT);
        return scheme + "://" + hostPart + (port < 0 || port == defaultPort ? "" : ":" + port);
    }

    private static String underPublicBase(String publicBase, String rawTarget) throws ForwardFormatException {
        // Regra 4.7.0 do adaptador .NET: caminho que começa com "//" ou "/\" é referência de rede e trocaria a autoridade.
        if (rawTarget.startsWith("//") || rawTarget.startsWith("/\\")) {
            throw new ForwardFormatException("the request path is a network-path reference");
        }
        checkOriginForm(rawTarget);
        URI base;
        try {
            base = new URI(publicBase);
        } catch (URISyntaxException e) {
            throw new ForwardFormatException("publicBaseUrl is not a valid URL");
        }
        if (base.getHost() == null || base.getScheme() == null) {
            throw new ForwardFormatException("publicBaseUrl is not an absolute URL");
        }
        String origin = originOf(base.getScheme().toLowerCase(Locale.ROOT), base.getHost(), base.getPort());
        String target = origin + rawTarget;
        // A autoridade resolvida tem de ser exatamente a configurada.
        try {
            URI resolved = new URI(target);
            if (!origin.equals(originOf(resolved.getScheme(), resolved.getHost(), resolved.getPort()))) {
                throw new ForwardFormatException("the resolved authority is not the configured one");
            }
        } catch (URISyntaxException e) {
            throw new ForwardFormatException("the resolved target is not a valid URI");
        }
        return target;
    }

    private static void checkOriginForm(String rawTarget) throws ForwardFormatException {
        if (!RAW_TARGET.matcher(rawTarget).matches()) {
            throw new ForwardFormatException("the request target has characters that must be percent-encoded");
        }
        int queryAt = rawTarget.indexOf('?');
        String path = queryAt < 0 ? rawTarget : rawTarget.substring(0, queryAt);
        if (DOT_SEGMENT.matcher(path).find()) {
            throw new ForwardFormatException("the request path has dot segments");
        }
    }

    private static String fromRequest(RequestView request, List<String> knownProxies, String rawTarget) throws ForwardFormatException {
        if (rawTarget.startsWith("//")) {
            throw new ForwardFormatException("the request target is not a plain origin-form path");
        }
        checkOriginForm(rawTarget);
        String scheme = request.encrypted() ? "https" : "http";
        List<String> hosts = request.headerValues("host");
        String host = hosts.size() == 1 ? hosts.get(0).trim() : "";
        if (fromKnownProxy(request, knownProxies)) {
            List<String> proto = request.headerValues("x-forwarded-proto");
            if (proto.size() == 1 && "https".equals(proto.get(0).trim())) {
                scheme = "https";
            }
            List<String> forwarded = request.headerValues("x-forwarded-host");
            if (forwarded.size() > 1) {
                throw new ForwardFormatException("several X-Forwarded-Host values");
            }
            if (forwarded.size() == 1 && !forwarded.get(0).trim().isEmpty()) {
                host = forwarded.get(0).trim();
            }
        }
        if (!HOST.matcher(host).matches()) {
            throw new ForwardFormatException("the Host is missing or malformed");
        }
        try {
            URI parsed = new URI(scheme + "://" + host + "/");
            if (parsed.getHost() == null || parsed.getRawUserInfo() != null || !"/".equals(parsed.getRawPath())
                || parsed.getRawQuery() != null || parsed.getPort() > 65535) {
                throw new ForwardFormatException("the Host is malformed");
            }
            return originOf(scheme, parsed.getHost(), parsed.getPort()) + rawTarget;
        } catch (URISyntaxException e) {
            throw new ForwardFormatException("the Host is malformed");
        }
    }

    /**
     * Monta o envelope. Lança {@link BodyTooLargeException} acima de 64 KiB e {@link ForwardFormatException} sem {@code @target-uri}.
     */
    public static ForwardedMessage build(RequestView request, SentomaruConfig config, String publicBaseOverride)
        throws BodyTooLargeException, ForwardFormatException {
        String uri = targetUri(request, config, publicBaseOverride);
        if (request.bodyTooLarge()) {
            throw new BodyTooLargeException();
        }
        byte[] body = request.body() == null ? new byte[0] : request.body();
        if (body.length > MAX_BODY_BYTES) {
            throw new BodyTooLargeException();
        }
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (Map.Entry<String, String> h : request.headers()) {
            String name = h.getKey().toLowerCase(Locale.ROOT);
            if (FORWARDED_HEADERS.contains(name)) {
                headers.computeIfAbsent(name, k -> new ArrayList<>()).add(h.getValue());
            }
        }
        // Sinais observados pelo cliente só valem como um valor; vários são descartados (ausente = desconhecido).
        List<String> signals = headers.get(SIGNALS_HEADER);
        if (signals != null && signals.size() != 1) {
            headers.remove(SIGNALS_HEADER);
        }
        String method = request.method() == null ? "" : request.method().toUpperCase(Locale.ROOT);
        return new ForwardedMessage(method, uri, headers, body.length == 0 ? "" : Base64.getEncoder().encodeToString(body));
    }
}
