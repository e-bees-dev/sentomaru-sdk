package br.com.ebees.sentomaru.verifier.core;

/** O corpo recebido passa de 64 KiB: não é encaminhado ao Sentomaru (413 {@code body-limit}). */
public final class BodyTooLargeException extends Exception {
    private static final long serialVersionUID = 1L;

    public BodyTooLargeException() {
        super("body-limit");
    }
}
