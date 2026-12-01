package br.com.ebees.sentomaru.protect.gradle;

/** A fail-closed stop. The code is a stable token (G-03h spec, "Recusas"); the detail never carries a secret. */
public final class ProtectRefusal extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final String code;

    public ProtectRefusal(String code, String detail) {
        super(code + ": " + detail);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
