package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.RequestView;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * {@link RequestView} sobre o Servlet. O caminho e a query saem CRUS: {@code getRequestURI()} (não decodificado, com o context path) e
 * {@code getQueryString()}; nunca {@code getRequestURL()}, que reconstrói a URL.
 */
final class ServletRequestView implements RequestView {
    private final HttpServletRequest request;
    private final BufferedBodyRequest buffered;

    ServletRequestView(HttpServletRequest request, BufferedBodyRequest buffered) {
        this.request = request;
        this.buffered = buffered;
    }

    @Override
    public String method() {
        return request.getMethod();
    }

    @Override
    public String rawTarget() {
        String query = request.getQueryString();
        return query == null ? request.getRequestURI() : request.getRequestURI() + "?" + query;
    }

    @Override
    public List<Map.Entry<String, String>> headers() {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        for (String name : Collections.list(request.getHeaderNames())) {
            for (String value : Collections.list(request.getHeaders(name))) {
                out.add(Map.entry(name, value));
            }
        }
        return out;
    }

    @Override
    public String remoteAddress() {
        return request.getRemoteAddr();
    }

    @Override
    public boolean encrypted() {
        return request.isSecure();
    }

    @Override
    public byte[] body() {
        try {
            byte[] head = buffered.bodyHead();
            return head.length > br.com.ebees.sentomaru.verifier.core.EnvelopeBuilder.MAX_BODY_BYTES ? new byte[0] : head;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public boolean bodyTooLarge() {
        try {
            return buffered.bodyTooLarge();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
