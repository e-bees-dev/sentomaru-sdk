"""Adaptador ASGI (FastAPI, Starlette, Quart, Django ASGI...). A operação protegida vem da rota do consumidor, nunca do cabeçalho.

    from sentomaru_verifier.asgi import protect, relay
    app = relay(sentomaru, prefix="/integrity")(app)
    orders = protect(sentomaru, operation="criar-pedido")(orders_app)

A autenticação do consumidor roda ANTES e deixa as claims em `scope["sentomaru.principal"]` (ou `get_principal(scope)`).
A decisão faz uma chamada HTTP síncrona (biblioteca padrão): roda em uma thread (`asyncio.to_thread`) e não bloqueia o laço de eventos."""
import asyncio
import json
from http import HTTPStatus
from urllib.parse import quote_from_bytes

from .extract import MAX_BODY_BYTES, Request
from .pipeline import Route
from .wsgi import _ROUTES, _PATH_SAFE

PRINCIPAL_KEY = "sentomaru.principal"
DECISION_KEY = "sentomaru.decision"
RAW_BODY_KEY = "sentomaru.raw_body"


def raw_target(scope):
    """O request-target cru: `raw_path` (bytes como chegaram, sem a query) + `query_string`. Sem `raw_path` recodifica `path`."""
    raw = scope.get("raw_path")
    if isinstance(raw, (bytes, bytearray)) and raw[:1] == b"/":
        path = bytes(raw).decode("latin-1")
    else:
        text = scope.get("path", "")
        root = scope.get("root_path", "")
        if root and not text.startswith(root):
            text = root + text
        path = quote_from_bytes(text.encode("utf-8"), safe=_PATH_SAFE)
    query = scope.get("query_string", b"")
    return path + ("?" + bytes(query).decode("latin-1") if query else "")


async def read_body(receive, limit=MAX_BODY_BYTES):
    """Lê o corpo cru (inclusive sem Content-Length) até `limit` bytes. Devolve (bytes, too_large, mensagens_lidas)."""
    chunks, size, messages = [], 0, []
    while True:
        message = await receive()
        messages.append(message)
        if message["type"] != "http.request":
            break
        part = message.get("body", b"") or b""
        size += len(part)
        if size > limit:
            return None, True, messages
        chunks.append(part)
        if not message.get("more_body"):
            break
    return b"".join(chunks), False, messages


def _request_of(scope, body, too_large):
    headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers", [])]
    client = scope.get("client")
    return Request(
        method=scope.get("method", ""), url=raw_target(scope), headers=headers, remote_address=client[0] if client else None,
        encrypted=scope.get("scheme") in ("https", "wss"), body=body, body_too_large=too_large,
    )


def _principal(sentomaru, scope):
    getter = sentomaru.config.get_principal
    return getter(scope) if callable(getter) else scope.get(PRINCIPAL_KEY)


async def _respond(send, status, payload, headers=None, close=False):
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    out = [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]
    out.extend((k.lower().encode("latin-1"), str(v).encode("latin-1")) for k, v in (headers or {}).items())
    if close:
        out.append((b"connection", b"close"))
    await send({"type": "http.response.start", "status": status, "headers": out})
    await send({"type": "http.response.body", "body": data})


def _replaying(receive, messages):
    pending = list(messages)

    async def replay():
        return pending.pop(0) if pending else await receive()
    return replay


def protect(sentomaru, operation, assurance_level=None, allow_operation_replay=False, public_base_url=None, use_challenge_handler=True):
    """Middleware ASGI de uma operação protegida (só HTTP; outros tipos de escopo passam). Aceitação chama a aplicação com
    `scope["sentomaru.decision"]` e o corpo reposto; id de operação admitido pela primeira vez que termina em 5xx é liberado."""
    route = Route(operation, assurance_level, allow_operation_replay, public_base_url, use_challenge_handler)

    def wrap(app):
        async def middleware(scope, receive, send):
            if scope["type"] != "http":
                return await app(scope, receive, send)
            body, too_large, messages = await read_body(receive)
            request = _request_of(scope, body, too_large)
            decision = await asyncio.to_thread(sentomaru.decide, request, route, _principal(sentomaru, scope))
            if decision.kind == "refuse":
                return await _respond(send, decision.status_code, decision.error, close=too_large)
            inner = dict(scope)
            inner[DECISION_KEY] = decision
            inner[RAW_BODY_KEY] = body
            seen = {}

            async def capturing(message):
                if message["type"] == "http.response.start":
                    seen["status"] = message["status"]
                await send(message)
            try:
                await app(inner, _replaying(receive, messages), capturing)
            finally:
                if seen.get("status", 0) >= 500:
                    sentomaru.release_in_background(decision)
        return middleware
    return wrap


def relay(sentomaru, prefix=""):
    """Repasse pronto: `POST {prefix}/challenges`, `POST {prefix}/v1/{org}/{app}/{env}/installations` e `.../sessions`. O desafio exige
    sessão autenticada (claims em `sentomaru.principal`) e `authorize_caller`. O que não casa segue para a aplicação."""
    def wrap(app):
        async def middleware(scope, receive, send):
            if scope["type"] != "http" or scope.get("method") != "POST":
                return await app(scope, receive, send)
            path = scope.get("path", "")
            if prefix:
                if not path.startswith(prefix):
                    return await app(scope, receive, send)
                path = path[len(prefix):]
            for pattern, name in _ROUTES:
                match = pattern.fullmatch(path)
                if not match:
                    continue
                if sentomaru.relay is None:
                    return await _respond(send, 503, {"code": "sentomaru-disabled"})
                body, too_large, _ = await read_body(receive)
                request = _request_of(scope, body, too_large)
                if name == "issue_challenge":
                    result = await asyncio.to_thread(sentomaru.relay.issue_challenge, request, None, _principal(sentomaru, scope))
                else:
                    result = await asyncio.to_thread(getattr(sentomaru.relay, name), request, match.group(3))
                return await _respond(send, result.status, result.body, result.headers, close=too_large)
            return await app(scope, receive, send)
        return middleware
    return wrap
