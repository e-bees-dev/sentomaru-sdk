package br.com.ebees.sentomaru.verifier.spring;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import br.com.ebees.sentomaru.verifier.core.SentomaruConfig;
import br.com.ebees.sentomaru.verifier.core.SentomaruConfigException;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

/** A partida recusa configuração insegura: a aplicação não sobe (equivalente ao ValidateOnStart). */
class StartupValidationTest {
    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(SentomaruAutoConfiguration.class));

    private static final String[] VALID = {
        "sentomaru.base-address=https://sentomaru.example", "sentomaru.public-base-url=https://consumer.example",
        "sentomaru.org=org-a", "sentomaru.app=app-a", "sentomaru.env=prod", "sentomaru.workload-token=t"};

    private static String[] with(String... extra) {
        String[] all = new String[VALID.length + extra.length];
        System.arraycopy(VALID, 0, all, 0, VALID.length);
        System.arraycopy(extra, 0, all, VALID.length, extra.length);
        return all;
    }

    private static String failureOf(org.springframework.boot.test.context.assertj.AssertableWebApplicationContext context) {
        Throwable t = context.getStartupFailure();
        assertNotNull(t, "a aplicação não podia subir");
        while (t.getCause() != null && !(t instanceof SentomaruConfigException)) {
            t = t.getCause();
        }
        assertTrue(t instanceof SentomaruConfigException, t.toString());
        return t.getMessage();
    }

    @Test
    void validProductionConfigStartsAndEnvironmentDefaultsToProduction() {
        runner.withPropertyValues(VALID).run(context -> {
            assertTrue(context.getStartupFailure() == null);
            SentomaruConfig config = context.getBean(SentomaruConfig.class);
            assertTrue(!config.development());
        });
    }

    @Test
    void failOpenOutsideDevelopmentStopsTheStartup() {
        runner.withPropertyValues(with("sentomaru.fail-open=true")).run(context -> assertTrue(failureOf(context).contains("failOpen")));
        runner.withPropertyValues(with("sentomaru.environment=production", "sentomaru.fail-open=true"))
            .run(context -> assertTrue(failureOf(context).contains("failOpen")));
    }

    @Test
    void springProfileNeverMakesItDevelopment() {
        // O perfil "dev" / "local" não muda nada: environment é explícito.
        runner.withPropertyValues(with("spring.profiles.active=dev,local,development", "sentomaru.fail-open=true"))
            .run(context -> assertTrue(failureOf(context).contains("failOpen")));
    }

    @Test
    void failOpenIsAcceptedOnlyInDevelopment() {
        runner.withPropertyValues(with("sentomaru.environment=development", "sentomaru.fail-open=true")).run(context -> assertTrue(context.getStartupFailure() == null));
    }

    @Test
    void unknownEnvironmentAndMissingScopeStopTheStartup() {
        runner.withPropertyValues(with("sentomaru.environment=staging")).run(context -> assertTrue(failureOf(context).contains("environment")));
        runner.run(context -> assertTrue(failureOf(context).contains("org")));
    }

    @Test
    void httpBaseAddressAndNoPublicBaseUrlAreRefusedInProduction() {
        runner.withPropertyValues("sentomaru.base-address=http://sentomaru.example", "sentomaru.public-base-url=https://consumer.example",
            "sentomaru.org=o", "sentomaru.app=a", "sentomaru.env=e", "sentomaru.workload-token=t")
            .run(context -> assertTrue(failureOf(context).contains("baseAddress deve usar https")));
        runner.withPropertyValues("sentomaru.base-address=https://sentomaru.example", "sentomaru.org=o", "sentomaru.app=a", "sentomaru.env=e",
            "sentomaru.workload-token=t").run(context -> assertTrue(failureOf(context).contains("publicBaseUrl ou knownProxies")));
    }

    @Test
    void disabledOutsideDevelopmentNeedsTheAcknowledgement() {
        runner.withPropertyValues("sentomaru.enabled=false", "sentomaru.org=o", "sentomaru.app=a", "sentomaru.env=e")
            .run(context -> assertTrue(failureOf(context).contains("disabledAcknowledged")));
        runner.withPropertyValues("sentomaru.enabled=false", "sentomaru.disabled-acknowledged=true", "sentomaru.org=o", "sentomaru.app=a",
            "sentomaru.env=e").run(context -> assertTrue(context.getStartupFailure() == null));
    }

    @Test
    void forwardHeadersStrategyWithoutPublicBaseUrlIsRefused() {
        runner.withPropertyValues("sentomaru.base-address=https://sentomaru.example", "sentomaru.known-proxies=10.0.0.5", "sentomaru.org=o",
            "sentomaru.app=a", "sentomaru.env=e", "sentomaru.workload-token=t", "server.forward-headers-strategy=framework")
            .run(context -> assertTrue(failureOf(context).contains("forward-headers-strategy")));
        // Com publicBaseUrl o @target-uri não depende do container: aceito.
        runner.withPropertyValues(with("server.forward-headers-strategy=framework")).run(context -> assertTrue(context.getStartupFailure() == null));
    }
}
