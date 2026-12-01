package br.com.ebees.sentomaru.verifier.spring;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Instala o {@link BufferedBodyRequest}. Barato: não lê nada até alguém pedir o corpo (a rota anotada, o repasse ou o controller).
 * Roda ANTES de qualquer filtro do host que leia o corpo; um filtro que o leia antes deste (compressão, log de requisição) tira os
 * bytes do Sentomaru, e a rota anotada então recusa (a prova não confere), nunca abre.
 */
final class BodyCaptureFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
        chain.doFilter(new BufferedBodyRequest(request), response);
    }
}
