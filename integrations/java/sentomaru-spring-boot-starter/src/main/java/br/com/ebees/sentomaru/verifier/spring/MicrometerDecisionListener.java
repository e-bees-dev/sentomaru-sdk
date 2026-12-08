package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.DecisionEvent;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * Contador {@code sentomaru.decisions} com rótulos FECHADOS: {@code operation} (da rota, validada), {@code outcome} e {@code status}. Na
 * recusa, também {@code sentomaru.refusals} com {@code operation}, {@code status} e {@code code} (um código conhecido ou {@code other}):
 * um medidor à parte, para cada nome manter sempre o mesmo conjunto de rótulos (o Prometheus recusa nomes com conjuntos diferentes).
 * Nunca sujeito, tenant, token, caminho nem corpo; nada vai ao Sentomaru.
 */
final class MicrometerDecisionListener implements SentomaruDecisionListener {
    private final MeterRegistry registry;

    MicrometerDecisionListener(MeterRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void accept(DecisionEvent event) {
        String status = Integer.toString(event.status());
        registry.counter("sentomaru.decisions", "operation", event.operation(), "outcome", event.outcome(), "status", status).increment();
        if (event.code() != null) {
            registry.counter("sentomaru.refusals", "operation", event.operation(), "status", status, "code", event.code()).increment();
        }
    }
}
