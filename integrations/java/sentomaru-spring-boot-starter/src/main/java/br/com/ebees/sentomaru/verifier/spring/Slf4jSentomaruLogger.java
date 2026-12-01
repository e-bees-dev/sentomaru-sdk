package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.SentomaruLogger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** O registro do núcleo no SLF4J. */
final class Slf4jSentomaruLogger implements SentomaruLogger {
    private final Logger logger = LoggerFactory.getLogger("br.com.ebees.sentomaru.verifier");

    @Override
    public void info(String message) {
        logger.info(message);
    }

    @Override
    public void warn(String message) {
        logger.warn(message);
    }

    @Override
    public void error(String message) {
        logger.error(message);
    }
}
