package br.com.ebees.sentomaru.verifier.spring;

import br.com.ebees.sentomaru.verifier.core.EnvelopeBuilder;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.SequenceInputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * Guarda o corpo CRU para o Sentomaru e o devolve intacto ao controller. {@code ContentCachingRequestWrapper} não serve: só guarda o que
 * o controller já leu. Aqui o corpo é lido DE UMA VEZ, na primeira necessidade, até {@code MAX_BODY_BYTES + 1} bytes (inclusive sem
 * {@code Content-Length}, ex.: chunked); o que passar do limite continua legível depois dos bytes guardados.
 */
final class BufferedBodyRequest extends HttpServletRequestWrapper {
    private static final int LIMIT = EnvelopeBuilder.MAX_BODY_BYTES + 1;

    private byte[] head;
    private boolean tooLarge;
    private InputStream source;
    private boolean streamHandedOut;

    BufferedBodyRequest(HttpServletRequest request) {
        super(request);
    }

    private void load() throws IOException {
        if (head != null) {
            return;
        }
        InputStream in = super.getInputStream();
        byte[] buffer = in.readNBytes(LIMIT);
        head = buffer;
        tooLarge = buffer.length >= LIMIT;
        source = in;
    }

    /** Os bytes crus (no máximo 65537). */
    byte[] bodyHead() throws IOException {
        load();
        return head;
    }

    boolean bodyTooLarge() throws IOException {
        load();
        return tooLarge;
    }

    @Override
    public ServletInputStream getInputStream() throws IOException {
        load();
        streamHandedOut = true;
        InputStream replay = tooLarge ? new SequenceInputStream(new ByteArrayInputStream(head), source) : new ByteArrayInputStream(head);
        return new ReplayStream(replay);
    }

    @Override
    public BufferedReader getReader() throws IOException {
        String encoding = getCharacterEncoding();
        Charset charset = encoding == null ? StandardCharsets.UTF_8 : Charset.forName(encoding);
        return new BufferedReader(new InputStreamReader(getInputStream(), charset));
    }

    boolean streamHandedOut() {
        return streamHandedOut;
    }

    private static final class ReplayStream extends ServletInputStream {
        private final InputStream in;
        private boolean finished;

        ReplayStream(InputStream in) {
            this.in = in;
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            finished = b < 0;
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            finished = n < 0;
            return n;
        }

        @Override
        public boolean isFinished() {
            return finished;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException("leitura assíncrona do corpo não é suportada pelo wrapper do Sentomaru");
        }
    }
}
