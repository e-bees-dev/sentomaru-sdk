package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.CallerResolver;
import br.com.ebees.sentomaru.verifier.core.ChallengeHandler;
import br.com.ebees.sentomaru.verifier.core.ClientResult;
import br.com.ebees.sentomaru.verifier.core.Enrollment;
import br.com.ebees.sentomaru.verifier.core.EvaluationPipeline;
import br.com.ebees.sentomaru.verifier.core.EvaluationRequest;
import br.com.ebees.sentomaru.verifier.core.EvaluationResponse;
import br.com.ebees.sentomaru.verifier.core.HttpSentomaruClient;
import br.com.ebees.sentomaru.verifier.core.Notices;
import br.com.ebees.sentomaru.verifier.core.Relay;
import br.com.ebees.sentomaru.verifier.core.SentomaruClient;
import br.com.ebees.sentomaru.verifier.core.SentomaruConfig;
import br.com.ebees.sentomaru.verifier.core.SentomaruConfigException;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication.Type;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Auto-configuração do starter (Servlet / Spring MVC). A configuração é VALIDADA na criação do contexto: uma configuração inválida
 * lança {@link SentomaruConfigException} e a aplicação não sobe (equivalente ao {@code ValidateOnStart} do .NET). Esta classe fica ativa
 * sempre que o starter está no classpath: sem configuração, a aplicação não sobe em vez de subir sem proteção.
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = Type.SERVLET)
@EnableConfigurationProperties(SentomaruProperties.class)
public class SentomaruAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    SentomaruConfig sentomaruConfig(SentomaruProperties p, Environment environment) {
        SentomaruConfig config = SentomaruConfig.builder()
            .environment(p.getEnvironment())
            .enabled(p.isEnabled())
            .disabledAcknowledged(p.isDisabledAcknowledged())
            .baseAddress(p.getBaseAddress())
            .publicBaseUrl(p.getPublicBaseUrl())
            .knownProxies(p.getKnownProxies())
            .org(p.getOrg())
            .app(p.getApp())
            .env(p.getEnv())
            .workloadToken(p.getWorkloadToken())
            .timeoutMs(p.getTimeout().toMillis())
            .enrollmentTimeoutMs(p.getEnrollmentTimeout().toMillis())
            .failOpen(p.isFailOpen())
            .allowAnonymousContext(p.isAllowAnonymousContext())
            .tokenBindingIdpIssuer(p.getTokenBindingIdpIssuer())
            .subjectClaims(p.getSubjectClaims())
            .tenantClaims(p.getTenantClaims())
            .logger(new Slf4jSentomaruLogger())
            .build();
        // Com a estratégia de cabeçalhos encaminhados ligada, o container já reescreveu host/esquema e removeu X-Forwarded-*: o
        // @target-uri sairia do host interno. Sem publicBaseUrl isso não é aceito; com ela, o @target-uri não depende do container.
        String strategy = environment.getProperty("server.forward-headers-strategy");
        if (config.enabled() && config.publicBaseUrl() == null && strategy != null && !strategy.isBlank() && !"none".equalsIgnoreCase(strategy)) {
            throw new SentomaruConfigException(List.of(
                "sem publicBaseUrl, server.forward-headers-strategy deve estar desligada (o container reescreve host e esquema antes do "
                    + "Sentomaru ler o @target-uri); configure sentomaru.public-base-url."));
        }
        return config;
    }

    @Bean
    @ConditionalOnMissingBean
    SentomaruClient sentomaruClient(SentomaruConfig config) {
        // enabled=false (development ou chave de emergência reconhecida) não tem baseAddress: o pipeline nem chega ao cliente.
        return config.enabled() ? new HttpSentomaruClient(config) : new UnavailableClient();
    }

    @Bean
    @ConditionalOnMissingBean
    Notices sentomaruNotices() {
        return new Notices();
    }

    @Bean
    @ConditionalOnMissingBean
    SentomaruClaimsProvider sentomaruClaimsProvider() {
        return new DefaultClaimsProvider();
    }

    @Bean
    @ConditionalOnMissingBean
    EvaluationPipeline sentomaruPipeline(SentomaruConfig config, SentomaruClient client, Notices notices,
                                         ObjectProvider<CallerResolver> callerResolver, ObjectProvider<ChallengeHandler> challengeHandler,
                                         ObjectProvider<SentomaruDecisionListener> listener) {
        return new EvaluationPipeline(config, client, notices, callerResolver.getIfAvailable(), challengeHandler.getIfAvailable(),
            listener.getIfAvailable());
    }

    @Bean
    @ConditionalOnMissingBean
    Relay sentomaruRelay(SentomaruConfig config, SentomaruClient client, ObjectProvider<CallerResolver> callerResolver,
                         ObjectProvider<Relay.CallerAuthorizer> authorizer) {
        return new Relay(config, client, callerResolver.getIfAvailable(), authorizer.getIfAvailable());
    }

    /** Captura do corpo cru, o mais cedo possível: um filtro do host que leia o corpo antes dele tira os bytes do Sentomaru. */
    @Bean
    FilterRegistrationBean<BodyCaptureFilter> sentomaruBodyCaptureFilter() {
        FilterRegistrationBean<BodyCaptureFilter> registration = new FilterRegistrationBean<>(new BodyCaptureFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 100);
        registration.setName("sentomaruBodyCaptureFilter");
        return registration;
    }

    @Bean
    WebMvcConfigurer sentomaruWebMvcConfigurer(EvaluationPipeline pipeline, SentomaruClaimsProvider claims, SentomaruClient client) {
        SentomaruInterceptor interceptor = new SentomaruInterceptor(pipeline, claims, client, new Slf4jSentomaruLogger());
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                registry.addInterceptor(interceptor);
            }
        };
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "sentomaru.enrollment", name = "enabled", havingValue = "true")
    @Import(SentomaruEnrollmentController.class)
    static class EnrollmentConfiguration {
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(MeterRegistry.class)
    @ConditionalOnBean(MeterRegistry.class)
    static class MetricsConfiguration {
        @Bean
        @ConditionalOnMissingBean(SentomaruDecisionListener.class)
        SentomaruDecisionListener sentomaruMicrometerListener(MeterRegistry registry) {
            return new MicrometerDecisionListener(registry);
        }
    }

    /** Cliente do kill switch: nunca fabrica um allow. */
    private static final class UnavailableClient implements SentomaruClient {
        @Override
        public ClientResult<EvaluationResponse> evaluate(EvaluationRequest request) {
            return ClientResult.failure(503, "integrity-unavailable");
        }

        @Override
        public ClientResult<Enrollment.ChallengeResponse> issueChallenge(Enrollment.ChallengeRequest request) {
            return ClientResult.failure(503, "integrity-unavailable");
        }

        @Override
        public ClientResult<Enrollment.EnrollmentResponse> completeEnrollment(Enrollment.Envelope envelope) {
            return ClientResult.failure(503, "integrity-unavailable");
        }

        @Override
        public ClientResult<Enrollment.RenewalResponse> renewSession(Enrollment.Envelope envelope) {
            return ClientResult.failure(503, "integrity-unavailable");
        }

        @Override
        public ClientResult<Enrollment.ReattestationChallengeResponse> issueReattestationChallenge(Enrollment.Envelope envelope) {
            return ClientResult.failure(503, "integrity-unavailable");
        }

        @Override
        public ClientResult<Enrollment.ReattestationResponse> reattest(Enrollment.Envelope envelope) {
            return ClientResult.failure(503, "integrity-unavailable");
        }

        @Override
        public ClientResult<Boolean> releaseOperation(String installationId, String operationId) {
            return ClientResult.failure(503, "integrity-unavailable");
        }
    }
}
