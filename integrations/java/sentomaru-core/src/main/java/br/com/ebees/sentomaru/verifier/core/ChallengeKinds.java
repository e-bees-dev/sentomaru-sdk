package br.com.ebees.sentomaru.verifier.core;

import java.util.regex.Pattern;

/** Tipos de desafio que o adaptador conhece (contrato v1.10). */
public final class ChallengeKinds {
    public static final String FRESH_SIGNALS = "fresh_signals";
    public static final String STEP_UP = "step_up";
    public static final String REATTEST = "reattest";

    private static final Pattern TOKEN = Pattern.compile("^[a-z][a-z0-9_]{0,31}$");

    private ChallengeKinds() {
    }

    /**
     * O tipo como o servidor mandou, se for um token de tipo (minúscula, depois até 31 minúsculas, dígitos ou {@code _}); senão
     * {@code null}. A guarda mantém valor malformado ou grande fora da resposta do app; nunca derruba um tipo bem formado, conhecido ou não.
     */
    public static String raw(String value) {
        return value != null && TOKEN.matcher(value).matches() ? value : null;
    }
}
