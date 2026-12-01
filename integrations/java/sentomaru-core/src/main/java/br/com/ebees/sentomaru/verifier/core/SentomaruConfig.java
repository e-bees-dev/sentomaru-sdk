package br.com.ebees.sentomaru.verifier.core;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Configuração validada e imutável. Só o {@link Builder#build()} a cria, e ele lança {@link SentomaruConfigException} com todos os
 * erros de uma vez. Regras do {@code SentomaruClientOptions.Validate} do .NET, com {@code environment} explícito no lugar do
 * {@code IHostEnvironment}.
 */
public final class SentomaruConfig {
    public static final Duration MAX_TIMEOUT = Duration.ofMinutes(5);
    public static final String DEFAULT_TENANT_CLAIM_1 = "tenant";
    public static final String DEFAULT_TENANT_CLAIM_2 = "tenant_id";

    private static final Pattern SCOPE = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
    private static final Pattern IPV4 = Pattern.compile("^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9A-Fa-f:.]+$");

    private final Environment environment;
    private final boolean enabled;
    private final boolean disabledAcknowledged;
    private final URI baseAddress;
    private final URI publicBaseUrl;
    private final List<String> knownProxies;
    private final String org;
    private final String app;
    private final String env;
    private final String workloadToken;
    private final long timeoutMs;
    private final long enrollmentTimeoutMs;
    private final boolean failOpen;
    private final boolean allowAnonymousContext;
    private final String tokenBindingIdpIssuer;
    private final List<String> subjectClaims;
    private final List<String> tenantClaims;
    private final SentomaruLogger logger;

    private SentomaruConfig(Builder b, Environment environment, URI baseAddress, URI publicBaseUrl, long timeoutMs, long enrollmentTimeoutMs) {
        this.environment = environment;
        this.enabled = b.enabled;
        this.disabledAcknowledged = b.disabledAcknowledged;
        this.baseAddress = baseAddress;
        this.publicBaseUrl = publicBaseUrl;
        this.knownProxies = List.copyOf(b.knownProxies);
        this.org = b.org;
        this.app = b.app;
        this.env = b.env;
        this.workloadToken = b.workloadToken;
        this.timeoutMs = timeoutMs;
        // O prazo da inscrição nunca é menor que o da avaliação (EnrollmentDeadline do .NET).
        this.enrollmentTimeoutMs = Math.max(timeoutMs, enrollmentTimeoutMs);
        this.failOpen = b.failOpen;
        this.allowAnonymousContext = b.allowAnonymousContext;
        this.tokenBindingIdpIssuer = b.tokenBindingIdpIssuer == null || b.tokenBindingIdpIssuer.isBlank() ? null : b.tokenBindingIdpIssuer;
        this.subjectClaims = List.copyOf(b.subjectClaims);
        this.tenantClaims = List.copyOf(b.tenantClaims);
        this.logger = b.logger;
    }

    public static Builder builder() {
        return new Builder();
    }

    public Environment environment() {
        return environment;
    }

    public boolean development() {
        return environment == Environment.DEVELOPMENT;
    }

    public boolean enabled() {
        return enabled;
    }

    public boolean disabledAcknowledged() {
        return disabledAcknowledged;
    }

    public URI baseAddress() {
        return baseAddress;
    }

    public URI publicBaseUrl() {
        return publicBaseUrl;
    }

    public List<String> knownProxies() {
        return knownProxies;
    }

    public String org() {
        return org;
    }

    public String app() {
        return app;
    }

    public String env() {
        return env;
    }

    /** O token de workload. Só o cliente HTTP o lê; nunca vai a log. */
    String workloadToken() {
        return workloadToken;
    }

    public long timeoutMs() {
        return timeoutMs;
    }

    public long enrollmentTimeoutMs() {
        return enrollmentTimeoutMs;
    }

    public boolean failOpen() {
        return failOpen;
    }

    public boolean allowAnonymousContext() {
        return allowAnonymousContext;
    }

    public String tokenBindingIdpIssuer() {
        return tokenBindingIdpIssuer;
    }

    public List<String> subjectClaims() {
        return subjectClaims;
    }

    public List<String> tenantClaims() {
        return tenantClaims;
    }

    public SentomaruLogger logger() {
        return logger;
    }

    /** Caminho com escopo {@code /v1/{org}/{app}/{env}/{endpoint}}. org, app e env já passaram por {@code SCOPE}: sem {@code /} nem {@code ..}. */
    public String scopedPath(String endpoint) {
        String clean = endpoint.replaceFirst("^/+", "");
        return "/v1/" + org + "/" + app + "/" + env + "/" + clean;
    }

    /** Construtor mutável; os valores só valem depois de {@link #build()}. */
    public static final class Builder {
        private String environment = Environment.PRODUCTION.value();
        private boolean enabled = true;
        private boolean disabledAcknowledged;
        private String baseAddress;
        private String publicBaseUrl;
        private List<String> knownProxies = List.of();
        private String org;
        private String app;
        private String env;
        private String workloadToken;
        private long timeoutMs = 2000;
        private long enrollmentTimeoutMs = 10_000;
        private boolean failOpen;
        private boolean allowAnonymousContext;
        private String tokenBindingIdpIssuer;
        private List<String> subjectClaims = List.of("sub");
        private List<String> tenantClaims = List.of(DEFAULT_TENANT_CLAIM_1, DEFAULT_TENANT_CLAIM_2);
        private SentomaruLogger logger = SentomaruLogger.system();

        private Builder() {
        }

        /** {@code development} ou {@code production} (padrão). Qualquer outro valor é erro de configuração. */
        public Builder environment(String value) {
            this.environment = value;
            return this;
        }

        public Builder enabled(boolean value) {
            this.enabled = value;
            return this;
        }

        public Builder disabledAcknowledged(boolean value) {
            this.disabledAcknowledged = value;
            return this;
        }

        public Builder baseAddress(String value) {
            this.baseAddress = value;
            return this;
        }

        public Builder publicBaseUrl(String value) {
            this.publicBaseUrl = value;
            return this;
        }

        public Builder knownProxies(List<String> value) {
            this.knownProxies = value == null ? List.of() : new ArrayList<>(value);
            return this;
        }

        public Builder org(String value) {
            this.org = value;
            return this;
        }

        public Builder app(String value) {
            this.app = value;
            return this;
        }

        public Builder env(String value) {
            this.env = value;
            return this;
        }

        public Builder workloadToken(String value) {
            this.workloadToken = value;
            return this;
        }

        public Builder timeoutMs(long value) {
            this.timeoutMs = value;
            return this;
        }

        public Builder enrollmentTimeoutMs(long value) {
            this.enrollmentTimeoutMs = value;
            return this;
        }

        public Builder failOpen(boolean value) {
            this.failOpen = value;
            return this;
        }

        public Builder allowAnonymousContext(boolean value) {
            this.allowAnonymousContext = value;
            return this;
        }

        public Builder tokenBindingIdpIssuer(String value) {
            this.tokenBindingIdpIssuer = value;
            return this;
        }

        public Builder subjectClaims(List<String> value) {
            this.subjectClaims = value == null || value.isEmpty() ? List.of("sub") : new ArrayList<>(value);
            return this;
        }

        public Builder tenantClaims(List<String> value) {
            this.tenantClaims = value == null || value.isEmpty()
                ? List.of(DEFAULT_TENANT_CLAIM_1, DEFAULT_TENANT_CLAIM_2) : new ArrayList<>(value);
            return this;
        }

        public Builder logger(SentomaruLogger value) {
            this.logger = Objects.requireNonNull(value, "logger");
            return this;
        }

        /**
         * Só para testes do mesmo pacote: monta SEM validar, para provar que o pipeline falha fechado mesmo com uma configuração
         * montada à mão (a validação da partida contornada).
         */
        SentomaruConfig buildUnchecked() {
            Environment parsed = Environment.parse(environment);
            return new SentomaruConfig(this, parsed == null ? Environment.PRODUCTION : parsed,
                baseAddress == null ? null : URI.create(baseAddress), publicBaseUrl == null ? null : URI.create(publicBaseUrl),
                timeoutMs, enrollmentTimeoutMs);
        }

        /** Valida tudo e devolve a configuração, ou lança com todos os erros. */
        public SentomaruConfig build() {
            List<String> errors = new ArrayList<>();
            Environment parsed = Environment.parse(environment);
            if (parsed == null) {
                errors.add("environment deve ser 'development' ou 'production'.");
            }
            boolean dev = parsed == Environment.DEVELOPMENT;

            for (String[] pair : new String[][] {{"org", org}, {"app", app}, {"env", env}}) {
                if (pair[1] == null || !SCOPE.matcher(pair[1]).matches()) {
                    errors.add(pair[0] + " é obrigatório (letras, dígitos, '.', '_' e '-', até 64 caracteres).");
                }
            }
            checkTimeout("timeoutMs", timeoutMs, errors);
            checkTimeout("enrollmentTimeoutMs", enrollmentTimeoutMs, errors);
            for (String proxy : knownProxies) {
                if (!isIpLiteral(proxy)) {
                    errors.add("knownProxies: '" + proxy + "' não é um endereço IP.");
                }
            }
            URI base = parseUrl(baseAddress, "baseAddress", errors);
            URI publicBase = parseUrl(publicBaseUrl, "publicBaseUrl", errors);

            if (!enabled) {
                if (!dev && !disabledAcknowledged) {
                    errors.add("enabled=false fora de development exige disabledAcknowledged=true.");
                }
            } else {
                if (allowAnonymousContext && !dev) {
                    errors.add("allowAnonymousContext=true só é permitido em development.");
                }
                if (failOpen && !dev) {
                    errors.add("failOpen=true só é permitido em development.");
                }
                if (base == null) {
                    if (baseAddress == null || baseAddress.isBlank()) {
                        errors.add("baseAddress é obrigatório.");
                    }
                } else if (!dev && !"https".equals(base.getScheme())) {
                    errors.add("baseAddress deve usar https fora de development.");
                }
                if (workloadToken == null || workloadToken.isBlank()) {
                    errors.add("workloadToken é obrigatório (leia do secret store, nunca de arquivo versionado).");
                }
                if (!dev && publicBase == null && knownProxies.isEmpty()) {
                    errors.add("publicBaseUrl ou knownProxies é obrigatório fora de development.");
                }
                if (publicBase != null && !dev && !"https".equals(publicBase.getScheme())) {
                    errors.add("publicBaseUrl deve usar https fora de development.");
                }
            }
            if (!errors.isEmpty()) {
                throw new SentomaruConfigException(errors);
            }
            if (!enabled && !dev) {
                logger.error("Sentomaru DESABILITADO fora de development (disabledAcknowledged=true): toda operação protegida roda sem verificação.");
            }
            return new SentomaruConfig(this, parsed, base, publicBase, timeoutMs, enrollmentTimeoutMs);
        }

        private static void checkTimeout(String key, long value, List<String> errors) {
            if (value <= 0) {
                errors.add(key + " deve ser um número positivo (milissegundos).");
            } else if (value > MAX_TIMEOUT.toMillis()) {
                errors.add(key + " deve ser de no máximo 5 minutos.");
            }
        }

        private static URI parseUrl(String value, String label, List<String> errors) {
            if (value == null || value.isEmpty()) {
                return null;
            }
            URI uri;
            try {
                uri = new URI(value);
            } catch (URISyntaxException e) {
                errors.add(label + " não é uma URL absoluta válida.");
                return null;
            }
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (uri.getHost() == null) {
                errors.add(label + " não é uma URL absoluta válida.");
                return null;
            }
            if (!scheme.equals("https") && !scheme.equals("http")) {
                errors.add(label + " deve ser uma URL http(s).");
                return null;
            }
            if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty()) {
                errors.add(label + " não pode carregar usuário ou senha.");
            }
            try {
                // Esquema em minúsculas: a comparação de https acima e o @target-uri dependem disso.
                return new URI(scheme, uri.getRawUserInfo(), uri.getHost(), uri.getPort(), uri.getRawPath(), uri.getRawQuery(), null);
            } catch (URISyntaxException e) {
                errors.add(label + " não é uma URL absoluta válida.");
                return null;
            }
        }

        static boolean isIpLiteral(String text) {
            if (text == null) {
                return false;
            }
            if (IPV4.matcher(text).matches()) {
                return true;
            }
            String bare = text.replaceFirst("%.*$", "");
            if (!bare.contains(":") || !IPV6_CHARS.matcher(bare).matches()) {
                return false;
            }
            try {
                // Com ':' e só dígitos hexadecimais o JDK trata o texto como literal IPv6 e nunca consulta o DNS.
                java.net.InetAddress.getByName(bare);
                return true;
            } catch (java.net.UnknownHostException e) {
                return false;
            }
        }
    }
}
