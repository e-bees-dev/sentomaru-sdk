package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.text.Normalizer;
import java.util.Locale;

/** O chamador da sessão que o CONSUMIDOR autenticou. Nunca vem de cabeçalho assinado nem do corpo do app. */
public record CallerContext(@JsonProperty("subject") String subject, @JsonProperty("tenant") String tenant) {

    /**
     * Um chamador utilizável nomeia um chamador: sujeito e tenant não vazios e nenhum deles um dos marcadores {@code anonymous} ou
     * {@code default}, que a API recusa com 400 {@code caller-context-reserved}.
     */
    public static boolean isUsable(String subject, String tenant) {
        return subject != null && tenant != null && !subject.isBlank() && !tenant.isBlank() && !reserved(subject) && !reserved(tenant);
    }

    @JsonIgnore
    public boolean usable() {
        return isUsable(subject, tenant);
    }

    /** Mesma comparação da API: Trim e dobra de compatibilidade Unicode (NFKC), sem distinguir caixa. */
    static boolean reserved(String value) {
        String folded = Normalizer.normalize(value.trim(), Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
        return folded.equals("anonymous") || folded.equals("default");
    }
}
