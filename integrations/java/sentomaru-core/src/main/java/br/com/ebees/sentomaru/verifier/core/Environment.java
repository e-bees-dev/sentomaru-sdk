package br.com.ebees.sentomaru.verifier.core;

/**
 * Ambiente declarado do adaptador. Sempre explícito e com padrão {@link #PRODUCTION}: nunca inferido de perfil Spring, de
 * variável de ambiente ou de propriedade do JVM. Esquecer de configurar resulta no modo seguro (Q4 do desenho).
 */
public enum Environment {
    DEVELOPMENT("development"),
    PRODUCTION("production");

    private final String value;

    Environment(String value) {
        this.value = value;
    }

    public String value() {
        return value;
    }

    /** O ambiente de um valor textual exato ({@code development} ou {@code production}), ou {@code null}. */
    static Environment parse(String text) {
        for (Environment e : values()) {
            if (e.value.equals(text)) {
                return e;
            }
        }
        return null;
    }
}
