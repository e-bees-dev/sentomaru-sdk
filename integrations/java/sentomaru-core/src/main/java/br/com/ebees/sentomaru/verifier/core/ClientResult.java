package br.com.ebees.sentomaru.verifier.core;

/**
 * Resultado de uma chamada ao Sentomaru: valor tipado ou falha com status e código. O cliente NUNCA fabrica um {@code allow}: uma
 * indisponibilidade volta como falha 503 e só o pipeline pode aplicar {@code failOpen} (development).
 */
public record ClientResult<T>(boolean ok, T value, int status, String code, String attestationReason, Integer retryAfterSeconds) {

    public static <T> ClientResult<T> success(T value, int status) {
        return new ClientResult<>(true, value, status, null, null, null);
    }

    public static <T> ClientResult<T> failure(int status, String code) {
        return new ClientResult<>(false, null, status, code, null, null);
    }

    public static <T> ClientResult<T> failure(int status, String code, String attestationReason, Integer retryAfterSeconds) {
        return new ClientResult<>(false, null, status, code, attestationReason, retryAfterSeconds);
    }
}
