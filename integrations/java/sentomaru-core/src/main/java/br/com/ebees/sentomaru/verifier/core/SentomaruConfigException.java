package br.com.ebees.sentomaru.verifier.core;

import java.util.List;

/** Configuração inválida: o cliente não é construído e a aplicação não sobe (equivalente ao {@code ValidateOnStart} do .NET). */
public final class SentomaruConfigException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final transient List<String> errors;

    public SentomaruConfigException(List<String> errors) {
        super("Sentomaru: configuração inválida:\n- " + String.join("\n- ", errors));
        this.errors = List.copyOf(errors);
    }

    /** Todos os erros de uma vez. */
    public List<String> errors() {
        return errors;
    }
}
