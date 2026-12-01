"""Cliente HTTP do serviço privado do Sentomaru (biblioteca padrão, sem dependências). Nunca fabrica um allow: uma indisponibilidade
volta como falha (503) e só o pipeline pode aplicar failOpen (development). Redirecionamentos são recusados: o token de workload
nunca segue um Location. Uma conexão por chamada (sem pool): simples e sem estado compartilhado entre threads."""
import email.utils
import http.client
import json
import math
import re
import socket
import ssl
import threading
import time
import ipaddress
from dataclasses import dataclass
from typing import Any, Optional

from .config import encode_component, scoped_path

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_NIL_UUID = "00000000-0000-0000-0000-000000000000"
MAX_RESPONSE_BYTES = 1024 * 1024
_STATUS_CODES = {400: "request-format", 401: "workload-required", 403: "workload-scope", 404: "route-format", 409: "replay",
                 422: "hardware-not-proven", 429: "rate-limited", 503: "store-unavailable"}


def _is_uuid(value):
    return isinstance(value, str) and _UUID.fullmatch(value) is not None and value != _NIL_UUID


def _is_text(value):
    return isinstance(value, str) and value.strip() != ""


def _is_integer(value):
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value) and value.is_integer())


@dataclass
class ClientResult:
    """`ok=True` com `value`, ou `ok=False` com `status`, `code`, `attestation_reason` e `retry_after_seconds`."""
    ok: bool
    value: Any = None
    status: int = 200
    code: Optional[str] = None
    attestation_reason: Optional[str] = None
    retry_after_seconds: Optional[int] = None


def _ok(value, status=200):
    return ClientResult(True, value, status)


def _fail(status, code, attestation_reason=None, retry_after_seconds=None):
    return ClientResult(False, None, status, code, attestation_reason, retry_after_seconds)


def _resolve(host, port, remaining):
    """`getaddrinfo` não aceita prazo e não é interrompível: roda em uma thread daemon e espera no máximo `remaining` segundos.
    Estourou: levanta _Transient (a thread presa termina sozinha quando o resolvedor responder). IP literal não resolve nada."""
    try:
        ipaddress.ip_address(host)
        return [(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM, 0, "", (host, port))]
    except ValueError:
        pass
    box = {}

    def work():
        try:
            box["result"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as error:
            box["error"] = error
    thread = threading.Thread(target=work, name="sentomaru-dns", daemon=True)
    thread.start()
    thread.join(max(remaining, 0.001))
    if thread.is_alive():
        raise _Transient("dns-timeout")
    if "error" in box or not box.get("result"):
        raise _Transient("dns-failure")
    return box["result"]


def _connect(base, deadline):
    """Conecta dentro do prazo total (DNS, TCP e TLS). A conexão sai pronta para o `http.client` usar (`conn.sock`)."""
    port = base.port or (443 if base.scheme == "https" else 80)
    last = "connect-failure"
    for family, kind, proto, _, address in _resolve(base.host, port, deadline - time.monotonic()):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _Transient("timeout")
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(remaining)
            sock.connect(address)
            if base.scheme == "https":
                sock.settimeout(max(deadline - time.monotonic(), 0.001))
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=base.host)
            return sock
        except OSError as error:
            sock.close()
            last = type(error).__name__
    raise _Transient(last)


class _Transient(Exception):
    """Falha de transporte (rede, timeout, redirecionamento): vira 503 store-unavailable, sem texto livre."""


def parse_retry_after(value, now=None):
    """Retry-After como segundos (delta ou data HTTP), 1..86400; None quando ausente, passado ou ilegível."""
    if not value:
        return None
    text = str(value).strip()
    if re.fullmatch(r"[0-9]+", text):
        seconds = int(text)
    else:
        try:
            at = email.utils.parsedate_to_datetime(text).timestamp()
        except (TypeError, ValueError, IndexError):
            return None
        seconds = at - (time.time() if now is None else now)
    if not seconds >= 0:
        return None
    return min(86400, max(1, math.ceil(seconds)))


def _parse_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _pick(source, fields):
    return {name: source[name] for name in fields if name in source}


_SHAPES = {
    "challenge": (
        ("challengeId", "challenge", "attestationChallenge", "expiresAt"),
        lambda v: _is_text(v.get("challenge")) or _is_text(v.get("attestationChallenge")) or _is_uuid(v.get("challengeId")),
    ),
    "enrollment": (
        ("installationId", "sessionId", "keyId", "subject", "tenant", "hardwareStatus", "attestationStatus", "attestationReason", "hardwareLevel"),
        lambda v: _is_uuid(v.get("installationId")) and _is_uuid(v.get("sessionId")) and _is_uuid(v.get("keyId")) and
        _is_text(v.get("hardwareStatus")) and v.get("attestationStatus") in ("notEvaluated", "verified", "untrusted"),
    ),
    "renewal": (
        ("installationId", "keyId", "sessionId", "expiresAt", "ttlSeconds", "chainExpiresAt"),
        lambda v: _is_uuid(v.get("installationId")) and _is_uuid(v.get("keyId")) and _is_uuid(v.get("sessionId")) and
        _is_integer(v.get("ttlSeconds")) and 1 <= v["ttlSeconds"] <= 86400,
    ),
}


class SentomaruClient:
    def __init__(self, config):
        self._config = config
        self._log = config.logger

    # --- transporte ---

    def _send(self, method, endpoint, payload, timeout_ms):
        """Devolve (status, resposta, ler_corpo, conexão). `ler_corpo()` lê até 1 MiB dentro do mesmo prazo total da chamada."""
        config = self._config
        base = config.base_address
        deadline = time.monotonic() + timeout_ms / 1000.0
        headers = {"Authorization": f"Bearer {config.workload_token}", "Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        factory = http.client.HTTPSConnection if base.scheme == "https" else http.client.HTTPConnection
        conn = factory(base.host, base.port or (443 if base.scheme == "https" else 80), timeout=timeout_ms / 1000.0)
        try:
            conn.sock = _connect(base, deadline)  # DNS, TCP e TLS sob o mesmo prazo total; o Host e o SNI seguem o nome configurado
            try:
                conn.request(method, scoped_path(config, endpoint), body=body, headers=headers)
                sock = conn.sock
                response = conn.getresponse()
            except (OSError, http.client.HTTPException) as error:
                conn.close()
                raise _Transient(type(error).__name__) from None
            if 300 <= response.status < 400:
                conn.close()
                raise _Transient("redirect-refused")  # o token de workload nunca segue um Location

            def read_body():
                declared = response.getheader("content-length")
                if declared is not None and declared.strip().isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                    raise ValueError("response too large")
                chunks, size = [], 0
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise _Transient("timeout")
                        if sock is not None:
                            sock.settimeout(remaining)
                        chunk = response.read1(8192)  # no máximo uma leitura de socket: o prazo total é conferido a cada volta
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > MAX_RESPONSE_BYTES:
                            raise ValueError("response too large")
                        chunks.append(chunk)
                except (OSError, http.client.HTTPException) as error:
                    raise _Transient(type(error).__name__) from None
                return b"".join(chunks).decode("utf-8", errors="replace")

            return response.status, response, read_body, conn
        except BaseException:
            conn.close()
            raise

    def _error_of(self, status, response, read_body):
        code = reason = None
        try:
            parsed = _parse_json(read_body())
            if isinstance(parsed, dict) and _is_text(parsed.get("code")):
                code = parsed["code"]
                reason = parsed.get("attestationReason") if isinstance(parsed.get("attestationReason"), str) else None
        except (ValueError, _Transient):
            pass  # corpo ilegível: vale o código do status
        return _fail(status, code or _STATUS_CODES.get(status, "internal-error"), reason, parse_retry_after(response.getheader("retry-after")))

    def _call(self, what, endpoint, method, payload, timeout_ms, on_success):
        """Executa uma chamada; qualquer exceção vira falha tipada (503 transitória, 500 inesperada), nunca um allow."""
        conn = None
        try:
            status, response, read_body, conn = self._send(method, endpoint, payload, timeout_ms)
            if 200 <= status < 300:
                return on_success(status, response, read_body)
            return self._error_of(status, response, read_body)
        except _Transient as error:
            self._log.warn(f"Sentomaru indisponível em {what}: {error}")
            return _fail(503, "store-unavailable")
        except Exception as error:  # noqa: BLE001 - nada escapa como allow
            self._log.error(f"Erro inesperado em {what}: {type(error).__name__}")
            return _fail(500, "internal-error")
        finally:
            if conn is not None:
                conn.close()

    def _shaped(self, shape, what):
        fields, valid = _SHAPES[shape]

        def on_success(status, _response, read_body):
            parsed = _parse_json(read_body())
            if not isinstance(parsed, dict) or not valid(parsed):
                self._log.error(f"Resposta inválida do Sentomaru em {what} (campos ausentes ou fora do contrato).")
                return _fail(502, "invalid-response")
            return _ok(_pick(parsed, fields), status)
        return on_success

    # --- operações ---

    def evaluate(self, request):
        def on_success(status, _response, read_body):
            parsed = _parse_json(read_body())
            if not isinstance(parsed, dict) or not all(_is_text(parsed.get(f)) for f in ("proofStatus", "policyStatus", "recommendedAction")):
                return _fail(500, "internal-error")
            return _ok(parsed, status)
        return self._call("evaluations", "evaluations", "POST", request, self._config.timeout_ms, on_success)

    def issue_challenge(self, request):
        return self._call("challenges", "challenges", "POST", request, self._config.timeout_ms, self._shaped("challenge", "challenges"))

    def complete_enrollment(self, envelope):
        return self._call("installations", "installations", "POST", envelope, self._config.enrollment_timeout_ms,
                          self._shaped("enrollment", "installations"))

    def renew_session(self, envelope):
        return self._call("sessions", "sessions", "POST", envelope, self._config.timeout_ms, self._shaped("renewal", "sessions"))

    def release_operation(self, installation_id, operation_id, timeout_ms=None):
        endpoint = f"installations/{encode_component(installation_id)}/operations/{encode_component(operation_id)}/release"
        return self._call("operations/release", endpoint, "POST", None, timeout_ms or self._config.timeout_ms,
                          lambda status, _r, _b: _ok(True, status))


def create_client(config):
    return SentomaruClient(config)
