package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.ApiError;
import br.com.ebees.sentomaru.verifier.core.Decision;
import br.com.ebees.sentomaru.verifier.core.EvaluationPipeline;
import br.com.ebees.sentomaru.verifier.core.OperationRelease;
import br.com.ebees.sentomaru.verifier.core.SentomaruClient;
import br.com.ebees.sentomaru.verifier.core.Route;
import br.com.ebees.sentomaru.verifier.core.SentomaruLogger;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.util.WebUtils;

/**
 * Resolve {@link SentomaruIntegrity} do handler e aplica a decisão do núcleo. Roda dentro do {@code DispatcherServlet}, portanto DEPOIS
 * de toda a cadeia de filtros (inclusive o Spring Security, que já autenticou o principal) e ANTES do controller. Rota sem anotação não
 * é tocada.
 */
public final class SentomaruInterceptor implements HandlerInterceptor {
    /** Atributo da requisição com a {@link Decision}, para o controller ler o veredito (recibo opaco, id de operação). */
    public static final String DECISION_ATTRIBUTE = SentomaruInterceptor.class.getName() + ".decision";

    private static final ObjectMapper JSON = new ObjectMapper();

    private final EvaluationPipeline pipeline;
    private final SentomaruClaimsProvider claims;
    private final SentomaruClient client;
    private final SentomaruLogger log;

    SentomaruInterceptor(EvaluationPipeline pipeline, SentomaruClaimsProvider claims, SentomaruClient client, SentomaruLogger log) {
        this.pipeline = pipeline;
        this.claims = claims;
        this.client = client;
        this.log = log;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        if (!(handler instanceof HandlerMethod method)) {
            return true;
        }
        SentomaruIntegrity annotation = AnnotatedElementUtils.findMergedAnnotation(method.getMethod(), SentomaruIntegrity.class);
        if (annotation == null) {
            annotation = AnnotatedElementUtils.findMergedAnnotation(method.getBeanType(), SentomaruIntegrity.class);
        }
        if (annotation == null) {
            return true;
        }
        BufferedBodyRequest buffered = WebUtils.getNativeRequest(request, BufferedBodyRequest.class);
        if (buffered == null) {
            // Sem o wrapper o corpo cru não é garantido: a prova não confere em produção. Nunca abre.
            log.error("Sentomaru: o filtro de captura do corpo cru não está na cadeia; recusando " + annotation.value() + ".");
            write(response, 503, ApiError.of("integrity-unavailable"));
            return false;
        }
        Route route = Route.of(annotation.value())
            .withAssuranceLevel(annotation.assuranceLevel())
            .withAllowOperationReplay(annotation.allowOperationReplay())
            .withPublicBaseUrl(annotation.publicBaseUrl().isEmpty() ? null : annotation.publicBaseUrl());
        Map<String, String> principalClaims = claims.claims(request);
        Decision decision = pipeline.decide(new ServletRequestView(request, buffered), principalClaims, route);
        request.setAttribute(DECISION_ATTRIBUTE, decision);
        if (decision.proceeds()) {
            return true;
        }
        write(response, decision.statusCode(), decision.error());
        return false;
    }

    /**
     * Depois da operação (e do tratamento de exceções do MVC): libera o id de operação de primeira admissão se o controller lançou uma
     * exceção não tratada ou a resposta é 5xx. Melhor esforço; nunca troca a resposta.
     */
    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
        if (request.getAttribute(DECISION_ATTRIBUTE) instanceof Decision decision) {
            OperationRelease.releaseIfNeeded(client, log, decision, response.getStatus(), ex != null);
        }
    }

    private static void write(HttpServletResponse response, int status, ApiError error) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getOutputStream().write(JSON.writeValueAsBytes(error));
    }
}
