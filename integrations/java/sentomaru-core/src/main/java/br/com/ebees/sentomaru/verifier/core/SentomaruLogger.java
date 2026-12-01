package br.com.ebees.sentomaru.verifier.core;

/**
 * Registro mínimo do núcleo (sem dependência de biblioteca de log). Nunca recebe {@code Authorization}, {@code Cookie}, corpo, token de
 * workload nem o sujeito: quem chama só passa texto já limpo.
 */
public interface SentomaruLogger {
    void info(String message);

    void warn(String message);

    void error(String message);

    /** Padrão do núcleo: {@link System.Logger}. O starter troca por SLF4J. */
    static SentomaruLogger system() {
        System.Logger logger = System.getLogger("br.com.ebees.sentomaru.verifier");
        return new SentomaruLogger() {
            @Override
            public void info(String message) {
                logger.log(System.Logger.Level.INFO, message);
            }

            @Override
            public void warn(String message) {
                logger.log(System.Logger.Level.WARNING, message);
            }

            @Override
            public void error(String message) {
                logger.log(System.Logger.Level.ERROR, message);
            }
        };
    }
}
