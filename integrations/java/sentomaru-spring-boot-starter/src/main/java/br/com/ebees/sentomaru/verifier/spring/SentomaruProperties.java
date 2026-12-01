package br.com.ebees.sentomaru.verifier.spring;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code sentomaru.*}. {@code environment} é SEMPRE explícito e o padrão é {@code production}: nunca é inferido do perfil Spring
 * (Q4 do desenho). Fail-open só existe com {@code environment: development}; fora dele a aplicação não sobe.
 */
@ConfigurationProperties("sentomaru")
public class SentomaruProperties {
    private String environment = "production";
    private boolean enabled = true;
    private boolean disabledAcknowledged;
    private String baseAddress;
    private String publicBaseUrl;
    private List<String> knownProxies = new ArrayList<>();
    private String org;
    private String app;
    private String env;
    /** Do secret store (variável de ambiente, Secrets Manager, Vault). Nunca de arquivo versionado. */
    private String workloadToken;
    private Duration timeout = Duration.ofSeconds(2);
    private Duration enrollmentTimeout = Duration.ofSeconds(10);
    private boolean failOpen;
    private boolean allowAnonymousContext;
    private String tokenBindingIdpIssuer;
    private List<String> subjectClaims = new ArrayList<>(List.of("sub"));
    private List<String> tenantClaims = new ArrayList<>(List.of("tenant", "tenant_id"));
    private final Enrollment enrollment = new Enrollment();

    public static class Enrollment {
        private boolean enabled;
        private String basePath = "/sentomaru";

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getBasePath() {
            return basePath;
        }

        public void setBasePath(String basePath) {
            this.basePath = basePath;
        }
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isDisabledAcknowledged() {
        return disabledAcknowledged;
    }

    public void setDisabledAcknowledged(boolean disabledAcknowledged) {
        this.disabledAcknowledged = disabledAcknowledged;
    }

    public String getBaseAddress() {
        return baseAddress;
    }

    public void setBaseAddress(String baseAddress) {
        this.baseAddress = baseAddress;
    }

    public String getPublicBaseUrl() {
        return publicBaseUrl;
    }

    public void setPublicBaseUrl(String publicBaseUrl) {
        this.publicBaseUrl = publicBaseUrl;
    }

    public List<String> getKnownProxies() {
        return knownProxies;
    }

    public void setKnownProxies(List<String> knownProxies) {
        this.knownProxies = knownProxies;
    }

    public String getOrg() {
        return org;
    }

    public void setOrg(String org) {
        this.org = org;
    }

    public String getApp() {
        return app;
    }

    public void setApp(String app) {
        this.app = app;
    }

    public String getEnv() {
        return env;
    }

    public void setEnv(String env) {
        this.env = env;
    }

    public String getWorkloadToken() {
        return workloadToken;
    }

    public void setWorkloadToken(String workloadToken) {
        this.workloadToken = workloadToken;
    }

    public Duration getTimeout() {
        return timeout;
    }

    public void setTimeout(Duration timeout) {
        this.timeout = timeout;
    }

    public Duration getEnrollmentTimeout() {
        return enrollmentTimeout;
    }

    public void setEnrollmentTimeout(Duration enrollmentTimeout) {
        this.enrollmentTimeout = enrollmentTimeout;
    }

    public boolean isFailOpen() {
        return failOpen;
    }

    public void setFailOpen(boolean failOpen) {
        this.failOpen = failOpen;
    }

    public boolean isAllowAnonymousContext() {
        return allowAnonymousContext;
    }

    public void setAllowAnonymousContext(boolean allowAnonymousContext) {
        this.allowAnonymousContext = allowAnonymousContext;
    }

    public String getTokenBindingIdpIssuer() {
        return tokenBindingIdpIssuer;
    }

    public void setTokenBindingIdpIssuer(String tokenBindingIdpIssuer) {
        this.tokenBindingIdpIssuer = tokenBindingIdpIssuer;
    }

    public List<String> getSubjectClaims() {
        return subjectClaims;
    }

    public void setSubjectClaims(List<String> subjectClaims) {
        this.subjectClaims = subjectClaims;
    }

    public List<String> getTenantClaims() {
        return tenantClaims;
    }

    public void setTenantClaims(List<String> tenantClaims) {
        this.tenantClaims = tenantClaims;
    }

    public Enrollment getEnrollment() {
        return enrollment;
    }
}
