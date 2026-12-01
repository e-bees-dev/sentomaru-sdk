package br.com.ebees.sentomaru.verifier.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A requisição do consumidor, neutra de framework. O adaptador do framework preenche; o núcleo só lê.
 */
public interface RequestView {
    /** Método HTTP como chegou. */
    String method();

    /**
     * O request-target CRU de origem: caminho mais query, como o cliente enviou (sem decodificar, sem normalizar). No Servlet:
     * {@code getRequestURI()} e {@code getQueryString()}, nunca {@code getRequestURL()}.
     */
    String rawTarget();

    /** Cabeçalhos na ordem recebida, um par por valor (duplicatas preservadas). Nomes em qualquer caixa. */
    List<Map.Entry<String, String>> headers();

    /** Endereço do par TCP direto, ou {@code null}. */
    String remoteAddress();

    /** A conexão direta com o servidor é TLS. */
    boolean encrypted();

    /** Os bytes crus do corpo, no máximo {@link EnvelopeBuilder#MAX_BODY_BYTES} + 1; mais que isso vira {@link #bodyTooLarge()}. */
    byte[] body();

    /** O corpo passou de {@link EnvelopeBuilder#MAX_BODY_BYTES}. */
    boolean bodyTooLarge();

    /** Valores do cabeçalho, comparando o nome sem diferenciar caixa. */
    default List<String> headerValues(String name) {
        String wanted = name.toLowerCase(Locale.ROOT);
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, String> h : headers()) {
            if (h.getKey().toLowerCase(Locale.ROOT).equals(wanted)) {
                out.add(h.getValue());
            }
        }
        return out;
    }
}
