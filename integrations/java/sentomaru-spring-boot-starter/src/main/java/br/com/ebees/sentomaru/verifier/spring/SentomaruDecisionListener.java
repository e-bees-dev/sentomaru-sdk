package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.DecisionEvent;
import java.util.function.Consumer;

/** Recebe um evento por decisão (operação, resultado, status). Um bean deste tipo substitui o de Micrometer. */
@FunctionalInterface
public interface SentomaruDecisionListener extends Consumer<DecisionEvent> {
}
