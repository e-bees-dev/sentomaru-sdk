package br.com.ebees.sentomaru.verifier.core;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Map;

/** {@code ForwardedMessageDto}: o envelope que o Sentomaru reconstrói para conferir a prova RFC 9421. */
public record ForwardedMessage(
    @JsonProperty("method") String method,
    @JsonProperty("uri") String uri,
    @JsonProperty("headers") Map<String, List<String>> headers,
    @JsonProperty("body") String body) {
}
