"""Adaptador WSGI (Flask, Django, Pyramid, Bottle...). A operação protegida vem da rota do consumidor, nunca do cabeçalho.

    from sentomaru_verifier.wsgi import protect, relay
    app = relay(sentomaru, prefix="/integrity")(app)                       # repasse (desafio, inscrição, renovação)
    orders = protect(sentomaru, operation="criar-pedido")(orders_app)      # uma rota/sub-aplicação protegida

A autenticação do consumidor roda ANTES e deixa as claims em `environ["sentomaru.principal"]` (ou `get_principal(environ)`).
Se a aplicação protegida lê o corpo, ela o lê de `environ["wsgi.input"]`: este middleware o repõe com os mesmos bytes."""
import io
import json
import re
from http import HTTPStatus
from urllib.parse import quote_from_bytes

from .extract import MAX_BODY_BYTES, Request
from .pipeline import Route

PRINCIPAL_KEY = "sentomaru.principal"
DECISION_KEY = "sentomaru.decision"
RAW_BODY_KEY = "sentomaru.raw_body"
_PATH_SAFE = "/:@!$&'()*+,;=-._~"


def raw_target(environ):
    """O request-target cru. `RAW_URI` (gunicorn) e `REQUEST_URI` (uWSGI, mod_wsgi) o trazem como chegou. Sem eles (wsgiref, por
    exemplo) o caminho é reconstruído do `PATH_INFO` já decodificado pelo servidor, recodificado: `%2F` e `/` ficam indistinguíveis
    nesse caso, e a prova do app então não confere (recusa, nunca aceita a mais)."""
    for key in ("RAW_URI", "REQUEST_URI"):
        value = environ.get(key)
        if isinstance(value, str) and value.startswith("/"):
            return value
    path = (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")).encode("latin-1", "replace")
    query = environ.get("QUERY_STRING", "")
    return quote_from_bytes(path, safe=_PATH_SAFE) + ("?" + query if query else "")


def headers_of(environ):
    pairs = []
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            pairs.append((key[5:].lower().replace("_", "-"), value))
        elif key in ("CONTENT_TYPE", "CONTENT_LENGTH") and value not in (None, ""):
            pairs.append((key.lower().replace("_", "-"), value))
    return pairs


def read_body(environ, limit=MAX_BODY_BYTES):
    """Lê o corpo cru até `limit` bytes. Devolve (bytes, False) ou (None, True) quando passa do limite. Sem Content-Length só lê quando o
    servidor declara `wsgi.input_terminated` (corpo chunked já remontado)."""
    stream = environ.get("wsgi.input")
    declared = environ.get("CONTENT_LENGTH")
    length = None
    if declared not in (None, ""):
        try:
            length = int(declared)
        except ValueError:
            return None, True
        if length < 0:
            return None, True
        if length > limit:
            return None, True
    elif not environ.get("wsgi.input_terminated"):
        return b"", False
    if stream is None:
        return b"", False
    chunks, size = [], 0
    while length is None or size < length:
        want = (limit + 1 - size) if length is None else min(8192, length - size)
        chunk = stream.read(min(8192, want))
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            return None, True
        chunks.append(chunk)
    return b"".join(chunks), False


def request_of(environ):
    body, too_large = read_body(environ)
    return Request(
        method=environ.get("REQUEST_METHOD", ""), url=raw_target(environ), headers=headers_of(environ),
        remote_address=environ.get("REMOTE_ADDR"), encrypted=environ.get("wsgi.url_scheme") == "https",
        body=body, body_too_large=too_large,
    )


def _principal(sentomaru, environ):
    getter = sentomaru.config.get_principal
    return getter(environ) if callable(getter) else environ.get(PRINCIPAL_KEY)


# PEP 3333 proíbe cabeçalhos hop-by-hop (Connection): quem fecha a conexão após um 413 sem ler o corpo é o servidor WSGI.
def _respond(start_response, status, payload, headers=None):
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    out = [("Content-Type", "application/json"), ("Content-Length", str(len(data)))]
    out.extend((name, value) for name, value in (headers or {}).items())
    start_response(f"{status} {HTTPStatus(status).phrase}", out)
    return [data]


def _restore_body(environ, request):
    body = request.body or b""
    environ["wsgi.input"] = io.BytesIO(body)
    environ["CONTENT_LENGTH"] = str(len(body))
    environ[RAW_BODY_KEY] = body


class _ReleaseOnClose:
    def __init__(self, inner, on_close):
        self._inner = inner
        self._on_close = on_close

    def __iter__(self):
        return iter(self._inner)

    def close(self):
        try:
            close = getattr(self._inner, "close", None)
            if close:
                close()
        finally:
            self._on_close()


def protect(sentomaru, operation, assurance_level=None, allow_operation_replay=False, public_base_url=None, use_challenge_handler=True):
    """Middleware WSGI de uma operação protegida. Recusa responde `{code, ...}` com o status da decisão; aceitação chama a aplicação com
    `environ["sentomaru.decision"]` (um `pipeline.Decision`). Id de operação admitido pela primeira vez que termina em 5xx é liberado."""
    route = Route(operation, assurance_level, allow_operation_replay, public_base_url, use_challenge_handler)

    def wrap(app):
        def middleware(environ, start_response):
            request = request_of(environ)
            decision = sentomaru.decide(request, route, _principal(sentomaru, environ))
            if decision.kind == "refuse":
                return _respond(start_response, decision.status_code, decision.error)
            _restore_body(environ, request)
            environ[DECISION_KEY] = decision
            seen = {}

            def capturing(status, headers, exc_info=None):
                seen["status"] = int(status.split(" ", 1)[0])
                return start_response(status, headers, exc_info) if exc_info else start_response(status, headers)

            def release():
                if seen.get("status", 0) >= 500:
                    sentomaru.release_in_background(decision)
            return _ReleaseOnClose(app(environ, capturing), release)
        return middleware
    return wrap


_ROUTES = (
    (re.compile(r"/challenges/?"), "issue_challenge"),
    (re.compile(r"/v1/([^/]+)/([^/]+)/([^/]+)/installations/?"), "complete_enrollment"),
    (re.compile(r"/v1/([^/]+)/([^/]+)/([^/]+)/sessions/?"), "renew_session"),
)


def relay(sentomaru, prefix=""):
    """Repasse pronto: expõe `POST {prefix}/challenges`, `POST {prefix}/v1/{org}/{app}/{env}/installations` e `.../sessions`. O desafio exige
    sessão autenticada (claims em `sentomaru.principal`) e `authorize_caller`. O que não casa segue para a aplicação."""
    def wrap(app):
        def middleware(environ, start_response):
            if environ.get("REQUEST_METHOD") != "POST":
                return app(environ, start_response)
            path = environ.get("PATH_INFO", "")
            if prefix:
                if not path.startswith(prefix):
                    return app(environ, start_response)
                path = path[len(prefix):]
            for pattern, name in _ROUTES:
                match = pattern.fullmatch(path)
                if not match:
                    continue
                if sentomaru.relay is None:
                    return _respond(start_response, 503, {"code": "sentomaru-disabled"})
                request = request_of(environ)
                env = match.group(3) if name != "issue_challenge" else None
                if name == "issue_challenge":
                    result = sentomaru.relay.issue_challenge(request, env=env, principal=_principal(sentomaru, environ))
                else:
                    result = getattr(sentomaru.relay, name)(request, env=env)
                return _respond(start_response, result.status, result.body, result.headers)
            return app(environ, start_response)
        return middleware
    return wrap
