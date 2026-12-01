package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.DecisionEvent;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * Contador {@code sentomaru.decisions} com rótulos FECHADOS: {@code operation} (da rota, validada), {@code outcome} e {@code status}.
 * Nunca sujeito, tenant, token nem corpo.
 */
final class MicrometerDecisionListener implements SentomaruDecisionListener {
    private final MeterRegistry registry;

    MicrometerDecisionListener(MeterRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void accept(DecisionEvent event) {
        registry.counter("sentomaru.decisions", "operation", event.operation(), "outcome", event.outcome(),
            "status", Integer.toString(event.status())).increment();
    }
}
