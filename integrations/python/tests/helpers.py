"""Apoio dos testes: caminhos dos vetores, logger gravador, requisição neutra, servidor Sentomaru falso (biblioteca padrão)."""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from sentomaru_verifier import Request, normalize_config  # noqa: E402

REPO_ROOT = HERE.parents[2]
SERVER_ADAPTER_VECTORS = REPO_ROOT / "contracts" / "sdk" / "server-adapter-vectors-v1.json"
WEB_ANTI_ATO_VECTORS = REPO_ROOT / "contracts" / "sdk" / "web-anti-ato-vectors-v1.json"
LLM_GUARDRAIL_VECTORS = REPO_ROOT / "contracts" / "sdk" / "llm-guardrail-vectors-v1.json"
SDK_VECTORS = REPO_ROOT / "verification" / "sdk" / "vectors" / "sdk-vectors-v1.json"


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class RecordingLogger:
    """Guarda tudo: os testes afirmam o que foi e o que NUNCA foi registrado."""

    def __init__(self):
        self.lines = []

    def info(self, message):
        self.lines.append(f"info: {message}")

    def warn(self, message):
        self.lines.append(f"warn: {message}")

    def error(self, message):
        self.lines.append(f"error: {message}")

    def text(self):
        return "\n".join(self.lines)


# Nomes dos vetores (camelCase) -> opções deste porte (snake_case).
OPTION_NAMES = {
    "environment": "environment", "enabled": "enabled", "disabledAcknowledged": "disabled_acknowledged", "baseAddress": "base_address",
    "publicBaseUrl": "public_base_url", "knownProxies": "known_proxies", "org": "org", "app": "app", "env": "env",
    "workloadToken": "workload_token", "timeoutMs": "timeout_ms", "enrollmentTimeoutMs": "enrollment_timeout_ms",
    "failOpen": "fail_open", "allowAnonymousContext": "allow_anonymous_context", "tokenBindingIdpIssuer": "token_binding_idp_issuer",
}


def options_from(vector_options):
    return {OPTION_NAMES[key]: value for key, value in vector_options.items() if key in OPTION_NAMES}


def config_from(*layers, logger=None):
    merged = {}
    for layer in layers:
        merged.update(options_from(layer or {}))
    merged["logger"] = logger or RecordingLogger()
    return normalize_config(**merged)


def neutral_request(method="POST", url="/api/ops", proof="both", body_bytes=1, headers=(), host=None, **rest):
    raw = []
    if host:
        raw.append(("Host", host))
    if proof in ("both", "input"):
        raw.append(("Signature-Input", 'sig1=("@method");created=1'))
    if proof in ("both", "signature"):
        raw.append(("Signature", "sig1=:AAAA:"))
    if proof == "blank":
        raw += [("Signature-Input", " "), ("Signature", "")]
    raw += [("Content-Type", "application/json"), ("Authorization", "Bearer user-secret-token"), ("Cookie", "session=secret")]
    raw += list(headers)
    return Request(method=method, url=url, headers=raw, body=b"x" * body_bytes, **rest)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _serve(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        record = {"method": self.command, "url": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
        self.server.seen.append(record)
        answer = self.server.handler(record, len(self.server.seen))
        if answer.get("hang"):
            self.server.release.wait(10)
            self.close_connection = True
            return
        if answer.get("delay"):
            self.server.release.wait(answer["delay"])
        if answer.get("drip"):
            count, interval = answer["drip"]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(count))
            self.end_headers()
            for _ in range(count):
                self.wfile.write(b" ")
                self.wfile.flush()
                self.server.release.wait(interval)
            return
        data = answer["raw"].encode() if "raw" in answer else json.dumps(answer.get("body", {})).encode()
        self.send_response(answer.get("status", 200))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (answer.get("headers") or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET = _serve


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # o cliente abortou (timeout, redirecionamento): esperado nos testes


class MockSentomaru:
    """Sentomaru falso (stdlib): responde o que o teste roteiriza e guarda o que recebeu."""

    def __init__(self, handler):
        self.server = _QuietServer(("127.0.0.1", 0), _Handler)
        self.server.seen = []
        self.server.handler = handler
        self.server.release = threading.Event()
        self.seen = self.server.seen
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self._thread.start()

    def close(self):
        self.server.release.set()
        self.server.shutdown()
        self.server.server_close()
