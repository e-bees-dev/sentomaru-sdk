"""Rotas que o app chama no backend do consumidor, que repassa ao Sentomaru (inscrição só por envelope). Framework-neutro: cada função
recebe a requisição neutra e devolve um RelayResponse. Kill switch (503 `sentomaru-disabled`) e escopo (404 `sentomaru-env-unknown`)
valem sem chamar o Sentomaru."""
import json
import re
from dataclasses import dataclass, field

from .errors import BodyTooLargeError, ForwardFormatError, MissingRawBodyError
from .extract import build_forwarded_message
from .pipeline import is_usable_caller, resolve_caller_context

_CODE_SHAPE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
# 403 que a requisição do app causou (e o app precisa ver); qualquer outro 401/403 é a credencial deste backend.
_SESSION_REFUSALS = frozenset({"session-unavailable", "session-expired", "operation-context", "enrollment-context", "installation-suspended"})


@dataclass
class RelayResponse:
    status: int
    body: dict
    headers: dict = field(default_factory=dict)


def _body(status, payload):
    return RelayResponse(status, payload, {})


def answer(result, what, success_status, logger):
    """Mapa de erros do repasse (inscrição, renovação, desafio): 2xx devolve o valor tipado; 400/409/413/422/429 com o código (o problema
    é a requisição do app); 401 só `proof-invalid`/`challenge-invalid`; 403 só as recusas de sessão; qualquer outro 4xx é credencial,
    escopo ou direito DESTE backend (502 `sentomaru-integration-error`: nunca chega ao app, que pode ler um 401 como "deslogar");
    5xx ou Sentomaru fora é 503 `sentomaru-unavailable`. O 429 leva o Retry-After do Sentomaru."""
    if result.ok:
        return RelayResponse(result.status if 200 <= result.status < 300 else success_status, result.value, {})
    status = result.status
    code = result.code if isinstance(result.code, str) and _CODE_SHAPE.fullmatch(result.code) else "integrity-error"  # nunca ecoa texto livre
    for_app = (status in (400, 409, 413, 422, 429) or (status == 401 and code in ("proof-invalid", "challenge-invalid")) or
               (status == 403 and code in _SESSION_REFUSALS))
    if for_app:
        reason = result.attestation_reason if isinstance(result.attestation_reason, str) and _CODE_SHAPE.fullmatch(result.attestation_reason) else "-"
        logger.warn(f"Sentomaru recusou {what}: Status={status}, Code={code}, AttestationReason={reason}")
        headers = {"retry-after": str(result.retry_after_seconds)} if result.retry_after_seconds else {}
        payload = {"code": code}
        if reason != "-":
            payload["attestationReason"] = reason
        return RelayResponse(status, payload, headers)
    if 400 <= status < 500:
        logger.error(f"Sentomaru recusou este backend em {what} (credencial, escopo ou direito): Status={status}, Code={code}")
        return _body(502, {"code": "sentomaru-integration-error"})
    logger.warn(f"Sentomaru indisponível em {what}: Status={status}, Code={code}")
    return _body(503, {"code": "sentomaru-unavailable"})


class Relay:
    def __init__(self, config, client):
        self._config = config
        self._client = client
        self._log = config.logger

    def _gate(self, env):
        if not self._config.enabled:
            return _body(503, {"code": "sentomaru-disabled"})
        if env is not None and env != self._config.env:
            return _body(404, {"code": "sentomaru-env-unknown"})
        return None

    def _envelope_of(self, request):
        try:
            return build_forwarded_message(request, self._config), None
        except BodyTooLargeError:
            return None, _body(413, {"code": "body-limit"})
        except ForwardFormatError:
            self._log.warn("Sentomaru: a requisição do app não pôde ser repassada (malformada).")
            return None, _body(400, {"code": "forward-format"})
        except MissingRawBodyError:
            self._log.error("Sentomaru: o corpo cru não foi capturado; veja o README (corpo cru).")
            return None, _body(503, {"code": "sentomaru-unavailable"})

    def _forward(self, request, env, what, success_status, call):
        refused = self._gate(env)
        if refused:
            return refused
        message, failure = self._envelope_of(request)
        if failure:
            return failure
        return answer(call({"request": message}), what, success_status, self._log)

    def issue_challenge(self, request, env=None, principal=None):
        """Desafio de inscrição para o chamador da sessão do consumidor. 401 sem sessão; 403 `caller-context-missing` sem chamador usável."""
        refused = self._gate(env)
        if refused:
            return refused
        if not principal:
            return _body(401, {"code": "authentication-required"})
        config = self._config
        caller = resolve_caller_context(config, principal, request)
        if not is_usable_caller(caller["subject"], caller["tenant"]):
            self._log.error("Sentomaru: sem sujeito/tenant da sessão autenticada para o desafio (caller-context-missing).")
            return _body(403, {"code": "caller-context-missing"})
        if not callable(config.authorize_caller):
            self._log.error("Sentomaru: authorize_caller não está configurado; o desafio é recusado.")
            return _body(503, {"code": "integrity-unavailable"})
        denied = config.authorize_caller(caller, request)
        if denied:
            status = denied.get("status") if isinstance(denied.get("status"), int) and 400 <= denied["status"] < 600 else 403
            return _body(status, denied.get("body") or {"code": "caller-not-authorized"})
        public_key_pem = None
        raw = request.body
        if isinstance(raw, (bytes, bytearray, memoryview)) and 0 < len(raw) <= 65536:
            try:
                parsed = json.loads(bytes(raw).decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("publicKeyPem"), str):
                    public_key_pem = parsed["publicKeyPem"]
            except ValueError:
                pass  # corpo sem JSON: desafio sem chave pública
        payload = {"subject": caller["subject"], "tenant": caller["tenant"]}
        if public_key_pem:
            payload["publicKeyPem"] = public_key_pem
        return answer(self._client.issue_challenge(payload), "o desafio", 201, self._log)

    def complete_enrollment(self, request, env=None):
        return self._forward(request, env, "a inscrição", 201, self._client.complete_enrollment)

    def renew_session(self, request, env=None):
        return self._forward(request, env, "a renovação de sessão", 200, self._client.renew_session)
