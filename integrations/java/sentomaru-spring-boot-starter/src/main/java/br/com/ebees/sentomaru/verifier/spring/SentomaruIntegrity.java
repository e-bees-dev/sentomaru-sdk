package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.Route;
import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Protege uma rota (ou todas as de um controller) com a verificação do Sentomaru. A operação é a DA ROTA, nunca a do cabeçalho
 * assinado. Uma rota SEM esta anotação não é protegida: o starter não adivinha o que proteger.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface SentomaruIntegrity {
    /** Nome da operação, {@code ^[a-z0-9_-]{2,32}$}. */
    String value();

    /**
     * {@code ZERO_TRUST} (padrão): só roda com prova válida. {@code OBSERVE} é SÓ TELEMETRIA e NÃO PROTEGE: quem omite os cabeçalhos
     * passa. Declare por operação que sabidamente fica sem proteção.
     */
    Route.AssuranceLevel assuranceLevel() default Route.AssuranceLevel.ZERO_TRUST;

    /** Uma repetição de id de operação já admitido roda de novo em vez de responder 409. */
    boolean allowOperationReplay() default false;

    /** Sobrescreve a base pública só nesta rota (vazio mantém a configurada). */
    String publicBaseUrl() default "";
}
