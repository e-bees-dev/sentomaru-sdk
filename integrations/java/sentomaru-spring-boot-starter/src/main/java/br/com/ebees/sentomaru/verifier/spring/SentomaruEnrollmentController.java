package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.Relay;
import br.com.ebees.sentomaru.verifier.core.RelayResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.WebUtils;

/**
 * As rotas que o app chama no BACKEND DO CONSUMIDOR, que repassa ao Sentomaru (inscrição só por envelope: o app não fala com o Sentomaru).
 * Ligadas por {@code sentomaru.enrollment.enabled=true}, sob {@code sentomaru.enrollment.base-path} (padrão {@code /sentomaru}):
 * {@code POST /challenges}, {@code POST /installations}, {@code POST /sessions}, {@code POST /reattestations/challenges} e {@code POST /reattestations}, cada uma também com {@code /{env}} antes (um escopo
 * diferente do configurado responde 404 {@code sentomaru-env-unknown}).
 *
 * <p>Nada aqui bloqueia por CSRF ou autenticação por conta própria: libere {@code installations}, {@code sessions} e {@code reattestations/**} (o envelope assinado é a
 * autorização) e exija sessão em {@code challenges} no Spring Security do consumidor.
 */
@RestController
@RequestMapping("${sentomaru.enrollment.base-path:/sentomaru}")
public class SentomaruEnrollmentController {
    private final Relay relay;
    private final SentomaruClaimsProvider claims;

    SentomaruEnrollmentController(Relay relay, SentomaruClaimsProvider claims) {
        this.relay = relay;
        this.claims = claims;
    }

    @PostMapping({"/challenges", "/{env}/challenges"})
    public ResponseEntity<Object> challenge(HttpServletRequest request, @PathVariable(required = false) String env) {
        return respond(relay.issueChallenge(view(request), env, claims.claims(request)));
    }

    @PostMapping({"/installations", "/{env}/installations"})
    public ResponseEntity<Object> installations(HttpServletRequest request, @PathVariable(required = false) String env) {
        return respond(relay.completeEnrollment(view(request), env));
    }

    @PostMapping({"/sessions", "/{env}/sessions"})
    public ResponseEntity<Object> sessions(HttpServletRequest request, @PathVariable(required = false) String env) {
        return respond(relay.renewSession(view(request), env));
    }

    @PostMapping({"/reattestations/challenges", "/{env}/reattestations/challenges"})
    public ResponseEntity<Object> reattestationChallenge(HttpServletRequest request, @PathVariable(required = false) String env) {
        return respond(relay.issueReattestationChallenge(view(request), env));
    }

    @PostMapping({"/reattestations", "/{env}/reattestations"})
    public ResponseEntity<Object> reattestations(HttpServletRequest request, @PathVariable(required = false) String env) {
        return respond(relay.reattest(view(request), env));
    }

    private static ServletRequestView view(HttpServletRequest request) {
        BufferedBodyRequest buffered = WebUtils.getNativeRequest(request, BufferedBodyRequest.class);
        if (buffered == null) {
            throw new IllegalStateException("o filtro de captura do corpo cru do Sentomaru não está na cadeia");
        }
        return new ServletRequestView(request, buffered);
    }

    private static ResponseEntity<Object> respond(RelayResponse response) {
        MultiValueMap<String, String> headers = new LinkedMultiValueMap<>();
        response.headers().forEach(headers::add);
        return ResponseEntity.status(HttpStatusCode.valueOf(response.status())).headers(h -> h.addAll(headers))
            .contentType(MediaType.APPLICATION_JSON).body(response.body());
    }
}
