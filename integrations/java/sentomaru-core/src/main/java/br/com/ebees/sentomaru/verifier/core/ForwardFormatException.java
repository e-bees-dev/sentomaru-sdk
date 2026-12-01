package br.com.ebees.sentomaru.verifier.core;

/** Não há {@code @target-uri} válido para a requisição (400 {@code forward-format}). O Sentomaru não é chamado. */
public final class ForwardFormatException extends Exception {
    private static final long serialVersionUID = 1L;

    public ForwardFormatException(String reason) {
        super("forward-format: " + reason);
    }
}
