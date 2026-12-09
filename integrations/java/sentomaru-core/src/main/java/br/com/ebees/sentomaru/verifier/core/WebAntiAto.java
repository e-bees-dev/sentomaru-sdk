package br.com.ebees.sentomaru.verifier.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Plano 46 / W-B11 + W-B12 + W-B14 (#608/#609, porte #635): the Anti-ATO members of Fraud contract v1.2 and the reading of the
 * {@code X-Sentomaru-Edge-*} headers of the edge connectors. Same behaviour as the Node port ({@code antiAtoWebSignals},
 * {@code leakedCredentialSignal}, {@code edgeWebSignals}) and the .NET adapter 4.37.0; neutral cases in the shared vector file
 * {@code web-anti-ato-vectors-v1.json}.
 */
public final class WebAntiAto {

    private static final Pattern JA4_SHAPE = Pattern.compile("[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}");
    private static final Pattern EDGE_SECRET = Pattern.compile("[!-~]{16,512}");
    private static final Pattern ASN_TEXT = Pattern.compile("[0-9]{1,10}");
    private static final List<String> KEYS = List.of("leakedCredentialHit", "ja4Automation", "ja4Fingerprint", "asnDatacenterOrTor", "cdpAutomation");
    private static final Set<String> PROVIDERS = Set.of("cloudflare", "aws-cloudfront", "fastly-compute", "envoy", "nginx");
    private static final Map<String, String> ALIASES = Map.of("cloudfront", "aws-cloudfront", "fastly", "fastly-compute");

    private WebAntiAto() {
    }

    /**
     * What the integrator trusts of its edge. Off unless {@code trustEdgeHeaders} is true AND {@code sharedSecret} is 16 to 512 visible
     * ASCII (the value the connector puts in {@code X-Sentomaru-Edge-Auth}). {@code trustedProviders}: the names the connectors stamp
     * (cloudflare, aws-cloudfront, fastly-compute, envoy, nginx; cloudfront and fastly are aliases); empty, nothing is read.
     * {@code datacenterOrTorAsns}: the integrator's own list (nothing is downloaded); an ASN outside it declares nothing.
     */
    public record EdgeSignalOptions(boolean trustEdgeHeaders, String sharedSecret, Collection<String> trustedProviders,
                                    Collection<Long> datacenterOrTorAsns) {
        public EdgeSignalOptions {
            trustedProviders = trustedProviders == null ? List.of() : List.copyOf(trustedProviders);
            datacenterOrTorAsns = datacenterOrTorAsns == null ? List.of() : List.copyOf(datacenterOrTorAsns);
        }

        /** The default: nothing is read. */
        public static EdgeSignalOptions off() {
            return new EdgeSignalOptions(false, null, List.of(), List.of());
        }
    }

    /**
     * Keeps only the members the backend really declared, by wire name. A null or absent value is left out (never sent as false); a
     * text or a number is not a boolean; a {@code ja4Fingerprint} outside the JA4 shape is dropped. Null when nothing is left.
     */
    public static Map<String, Object> webSignals(Map<String, ?> signals) {
        if (signals == null) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (String key : KEYS) {
            Object value = signals.get(key);
            if (key.equals("ja4Fingerprint")) {
                if (value instanceof String text && JA4_SHAPE.matcher(text).matches()) {
                    out.put(key, text);
                }
            } else if (value instanceof Boolean flag) {
                out.put(key, flag);
            }
        }
        return out.isEmpty() ? null : out;
    }

    /**
     * Fail-open (#608, ExampleBackend#1819): a leaked-credential check that did not complete ({@code checked} not true) declares nothing, never
     * "not leaked"; only the boolean {@code compromised} goes out, as {@code leakedCredentialHit}.
     */
    public static Map<String, Object> leakedCredentialSignal(Map<String, ?> result) {
        if (result == null || !Boolean.TRUE.equals(result.get("checked")) || !(result.get("compromised") instanceof Boolean compromised)) {
            return null;
        }
        return Map.of("leakedCredentialHit", compromised);
    }

    /** {@link #edgeWebSignals(Function, EdgeSignalOptions)} over a map of header name to values, names compared without case. */
    public static Map<String, Object> edgeWebSignals(Map<String, ? extends Collection<String>> headers, EdgeSignalOptions options) {
        if (headers == null) {
            return null;
        }
        return edgeWebSignals(name -> {
            List<String> values = new ArrayList<>();
            headers.forEach((key, list) -> {
                if (key != null && key.equalsIgnoreCase(name) && list != null) {
                    values.addAll(list);
                }
            });
            return values;
        }, options);
    }

    /**
     * Maps the edge connectors' headers to Anti-ATO web signals ONLY when the integrator trusts its edge and the provider is listed: a
     * client reaching the origin without the edge can forge them. The switch alone is not trust: the request must carry exactly one
     * {@code X-Sentomaru-Edge-Auth} equal (fixed time) to the shared secret; with the switch on and no valid secret nothing is read (fail
     * closed). The JA4 text goes as {@code ja4Fingerprint} (the server matches its curated table); an ASN declares
     * {@code asnDatacenterOrTor: true} only when it is in the integrator's list, otherwise nothing. Null when nothing is declared.
     *
     * @param headerValues every value of a header, given its lower-case name (a servlet {@code getHeaders} fits)
     */
    public static Map<String, Object> edgeWebSignals(Function<String, ? extends Collection<String>> headerValues, EdgeSignalOptions options) {
        if (options == null || !options.trustEdgeHeaders() || headerValues == null || options.trustedProviders().isEmpty()
            || options.sharedSecret() == null || !EDGE_SECRET.matcher(options.sharedSecret()).matches()) {
            return null;
        }
        String auth = single(headerValues, "x-sentomaru-edge-auth", 512);
        if (auth == null || !MessageDigest.isEqual(sha256(auth), sha256(options.sharedSecret()))) {
            return null;
        }
        String stamped = single(headerValues, "x-sentomaru-edge-provider", 64);
        String provider = stamped == null ? "" : canonical(stamped);
        if (!PROVIDERS.contains(provider) || options.trustedProviders().stream().noneMatch(p -> canonical(p).equals(provider))) {
            return null;
        }
        Map<String, Object> signals = new LinkedHashMap<>();
        String ja4 = single(headerValues, "x-sentomaru-edge-ja4", 64);
        signals.put("ja4Fingerprint", ja4 == null ? null : ja4.strip());
        String asnText = single(headerValues, "x-sentomaru-edge-asn", 64);
        if (asnText != null && ASN_TEXT.matcher(asnText.strip()).matches()) {
            long asn = Long.parseLong(asnText.strip());
            if (asn > 0 && options.datacenterOrTorAsns().contains(asn)) {
                signals.put("asnDatacenterOrTor", Boolean.TRUE);
            }
        }
        return webSignals(signals);
    }

    private static String single(Function<String, ? extends Collection<String>> headerValues, String name, int limit) {
        Collection<String> values = headerValues.apply(name);
        if (values == null || values.size() != 1) {
            return null;
        }
        String value = values.iterator().next();
        return value != null && !value.isEmpty() && value.length() <= limit && value.indexOf(',') < 0 ? value : null;
    }

    private static String canonical(String value) {
        String v = value == null ? "" : value.strip().toLowerCase(Locale.ROOT);
        return ALIASES.getOrDefault(v, v);
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
