"""A decisão de uma requisição, sem framework: o que o atributo/middleware responde para a mesma requisição. Uma chamada avalia no
máximo uma vez (um nonce). O que acontece depois da operação (liberar o id de operação após 5xx) fica com o chamador."""
import re
import threading
import time
import unicodedata
from dataclasses import dataclass
from typing import Any, Optional

from .binding import token_binding_for_principal
from .client import ClientResult
from .errors import BodyTooLargeError, ForwardFormatError
from .extract import build_forwarded_message, has_proof_headers

CHALLENGE_FRESH_SIGNALS = "fresh_signals"
CHALLENGE_STEP_UP = "step_up"
CHALLENGE_REATTEST = "reattest"
_KIND_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,31}")
_OPERATION = re.compile(r"[a-z0-9_-]{2,32}")
_RESERVED = frozenset({"anonymous", "default"})
_CREDENTIAL_CODES = frozenset({"workload-required", "workload-kind", "workload-scope"})
# Códigos de recusa que a métrica de decisão aceita como rótulo: os que este pacote emite e os que o servidor Sentomaru documenta para a
# avaliação. Qualquer outro (um reasonCode de política, um código novo do servidor) vira "other", para o rótulo continuar fechado.
DECISION_CODES = frozenset({
    "proof-required", "proof-invalid", "caller-context-missing", "body-limit", "forward-format", "integrity-unavailable", "integrity-error",
    "invalid-response", "operation-replayed", "challenge-required", "policy-denied", "message-format", "evaluation-format", "signals-format",
    "request-format", "route-format", "session-unavailable", "session-expired", "installation-suspended", "operation-context",
    "authentication-required", "replay", "hardware-not-proven", "rate-limited", "internal-error", "store-unavailable",
})


@dataclass(frozen=True)
class Route:
    """Declaração do consumidor para uma operação protegida. A operação vem da rota, nunca do cabeçalho assinado."""
    operation: str
    assurance_level: Optional[str] = None  # 'zero-trust' (padrão) | 'observe'
    allow_operation_replay: bool = False
    public_base_url: Optional[str] = None
    use_challenge_handler: bool = True


@dataclass
class Decision:
    kind: str  # 'proceed' | 'refuse'
    reason: Optional[str] = None
    status_code: int = 200
    error: Optional[dict] = None
    evaluation: Optional[dict] = None
    operation_id: Optional[str] = None
    first_admission: Optional[bool] = None
    observation: Optional[dict] = None
    step_up_proceeded: bool = False


def raw_challenge_kind(value):
    """O tipo de desafio como o servidor mandou, se for um token de tipo (minúsculas, dígitos e '_'); senão None.
    Nunca derruba um tipo bem formado."""
    return value if isinstance(value, str) and _KIND_TOKEN.fullmatch(value) else None


def _reserved(value):
    # Mesma comparação da API: Trim e dobra de compatibilidade Unicode (NFKC), sem distinguir caixa.
    return unicodedata.normalize("NFKC", value.strip()).lower() in _RESERVED


def is_usable_caller(subject, tenant):
    return (isinstance(subject, str) and isinstance(tenant, str) and subject.strip() != "" and tenant.strip() != "" and
            not _reserved(subject) and not _reserved(tenant))


def _first_claim(principal, names):
    if not isinstance(principal, dict):
        return ""
    for name in names:
        value = principal.get(name)
        if isinstance(value, str) and value != "":
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
    return ""


def resolve_caller_context(config, principal, request):
    """Resolve sujeito e tenant da sessão autenticada pelo consumidor (`context_resolver` ou claims padrão)."""
    if config.context_resolver is not None:
        resolved = config.context_resolver(principal, request) or {}
        return {"subject": resolved.get("subject") or "", "tenant": resolved.get("tenant") or ""}
    return {"subject": _first_claim(principal, config.subject_claims), "tenant": _first_claim(principal, config.tenant_claims)}


class Notices:
    """Avisos de processo: o default de política uma vez; a falta de chamador no máximo uma vez por minuto."""

    def __init__(self):
        self._lock = threading.Lock()
        self._default_policy_warned = False
        self._missing_caller_at = float("-inf")

    def first_default_policy(self):
        with self._lock:
            if self._default_policy_warned:
                return False
            self._default_policy_warned = True
            return True

    def missing_caller_log_due(self, now=None):
        now = time.monotonic() if now is None else now
        with self._lock:
            if now - self._missing_caller_at < 60:
                return False
            self._missing_caller_at = now
            return True


def _proceed(reason, evaluation=None):
    return Decision("proceed", reason=reason, status_code=200, evaluation=evaluation)


def _refuse(status, error, evaluation=None):
    return Decision("refuse", status_code=status, error=error, evaluation=evaluation)


def decision_code(code):
    """O código da recusa como rótulo fechado: conhecido, ou "other"."""
    return code if isinstance(code, str) and code in DECISION_CODES else "other"


def _record(config, operation, decision):
    if callable(config.on_decision):
        try:
            proceeds = decision.kind == "proceed"
            outcome = decision.reason if proceeds else "refused"
            # Só rótulos fechados: nunca sujeito, tenant, token, caminho ou corpo.
            code = None if proceeds else decision_code((decision.error or {}).get("code"))
            config.on_decision({"operation": operation, "outcome": outcome, "status": decision.status_code, "code": code})
        except Exception:  # noqa: BLE001 - métrica nunca muda a decisão
            pass
    return decision


def _observation_of(evaluation):
    return {
        "status": 200,
        "action": evaluation.get("recommendedAction"),
        "installationId": evaluation.get("installationId"),
        "proofStatus": evaluation.get("proofStatus"),
        "challengeKind": raw_challenge_kind(evaluation.get("challengeKind")) if evaluation.get("recommendedAction") == "challenge" else None,
    }


@dataclass
class Context:
    config: Any
    client: Any
    notices: Notices
    request: Any
    principal: Any = None


def decide(context, route):
    config, client, request, principal = context.config, context.client, context.request, context.principal
    notices = context.notices or Notices()
    log = config.logger
    operation = route.operation
    if not isinstance(operation, str) or not _OPERATION.fullmatch(operation):
        log.error("Sentomaru: nome de operação inválido na rota (use ^[a-z0-9_-]{2,32}$); recusando.")
        return _record(config, "invalid", _refuse(503, {"code": "integrity-unavailable"}))

    def finish(decision):
        return _record(config, operation, decision)

    if not config.enabled:
        if config.development:
            log.warn(f"Sentomaru desabilitado (development); {operation} está sem proteção.")
            return finish(_proceed("disabled"))
        if not config.disabled_acknowledged:
            log.error(f"Sentomaru enabled=false sem disabledAcknowledged fora de development; recusando {operation}.")
            return finish(_refuse(503, {"code": "integrity-unavailable"}))
        log.error(f"Sentomaru DESABILITADO (chave de emergência reconhecida): {operation} roda sem verificação.")
        return finish(_proceed("disabled"))

    has_proof = has_proof_headers(request)
    if route.assurance_level == "observe":
        observed = _observe_only(context, route, notices, has_proof)
        decision = _proceed("observe", observed)
        decision.observation = _observation_of(observed) if observed else None
        return finish(decision)
    if client is None:
        log.error(f"Cliente Sentomaru não configurado; recusando a operação protegida {operation}.")
        return finish(_refuse(503, {"code": "integrity-unavailable"}))
    # Prova ausente é sempre 401: failOpen cobre queda do Sentomaru, nunca prova ausente.
    if not has_proof:
        return finish(_refuse(401, {"code": "proof-required"}))

    caller = _caller_for(context, operation, notices)
    if caller is None:
        return finish(_refuse(403, {"code": "caller-context-missing"}))

    result = _evaluate_guarded(context, route, caller)
    if result == "body-limit":
        return finish(_refuse(413, {"code": "body-limit"}))

    if not result.ok:
        if result.status == 503 and config.fail_open:
            if config.development:
                log.warn(f"Sentomaru indisponível; failOpen (development) deixa {operation} rodar sem verificação.")
                return finish(_proceed("fail_open"))
            log.error(f"failOpen é ignorado fora de development; recusando {operation}.")
        if result.code in _CREDENTIAL_CODES:
            # Divergência deliberada do adaptador .NET (que repassa o 401/403): a credencial é DESTE backend, e um 401 que chega ao app
            # pode ser lido como "deslogar o usuário". Vira 503 integrity-unavailable com log de erro.
            log.error(f"Sentomaru recusou a credencial de workload deste backend ({result.code}); {operation} responde 503.")
            return finish(_refuse(503, {"code": "integrity-unavailable"}))
        error = {"code": result.code or "integrity-error"}
        if result.attestation_reason:
            error["attestationReason"] = result.attestation_reason
        return finish(_refuse(result.status if result.status > 0 else 403, error))

    evaluation = result.value
    if evaluation.get("policySource") == "default" and notices.first_default_policy():
        log.warn("Sentomaru: nenhuma política publicada para este escopo; vale a política padrão embutida (aviso uma vez por processo).")
    operation_id = evaluation.get("operationId") if isinstance(evaluation.get("operationId"), str) else None
    first_admission = evaluation.get("firstAdmission") if isinstance(evaluation.get("firstAdmission"), bool) else None

    def with_extra(decision):
        decision.operation_id = operation_id
        decision.first_admission = first_admission
        decision.observation = _observation_of(evaluation)
        return decision

    action = evaluation.get("recommendedAction")
    if action in ("allow", "shadow"):
        if first_admission is False and not route.allow_operation_replay:
            log.info(f"Sentomaru: {operation} repetiu um id de operação já admitido; não roda de novo.")
            return finish(with_extra(_refuse(409, {"code": "operation-replayed"}, evaluation)))
        if action == "shadow":
            log.info(f"Sentomaru shadow para {operation}: {evaluation.get('policyStatus')}")
        return finish(with_extra(_proceed("verified", evaluation)))
    if action == "challenge":
        kind = raw_challenge_kind(evaluation.get("challengeKind"))
        if route.use_challenge_handler and kind == CHALLENGE_STEP_UP and _step_up_proceeds(context, operation, evaluation):
            log.info(f"Sentomaru step_up para {operation}: o gancho do consumidor deixou seguir.")
            decision = with_extra(_proceed("step_up_proceeded", evaluation))
            decision.step_up_proceeded = True
            return finish(decision)
        log.warn(f"Sentomaru exige desafio em {operation} (tipo {kind or 'nenhum'}).")
        error = {"code": "challenge-required"}
        if kind:
            error["challengeKind"] = kind
        return finish(with_extra(_refuse(401, error, evaluation)))
    reasons = evaluation.get("reasonCodes") if isinstance(evaluation.get("reasonCodes"), list) else []
    log.warn(f"Sentomaru negou {operation}. Motivo: {','.join(str(r) for r in reasons)}")
    first = reasons[0] if reasons and isinstance(reasons[0], str) else "policy-denied"
    return finish(with_extra(_refuse(403, {"code": first}, evaluation)))


def _caller_for(context, operation, notices):
    config = context.config
    caller = resolve_caller_context(config, context.principal, context.request)
    if is_usable_caller(caller["subject"], caller["tenant"]):
        return caller
    if config.development and config.allow_anonymous_context:
        config.logger.warn(f"Sentomaru: sem contexto de chamador em {operation}; allowAnonymousContext (development) usa placeholders.")
        return {
            "subject": "development-anonymous" if caller["subject"].strip() == "" else caller["subject"],
            "tenant": "development-default" if caller["tenant"].strip() == "" else caller["tenant"],
        }
    if notices.missing_caller_log_due():
        config.logger.error(f"Sentomaru: sem sujeito/tenant da sessão autenticada em {operation} (caller-context-missing; no máximo uma vez por minuto). "
                            "Autentique a rota ou configure context_resolver para ler suas claims.")
    return None


def _evaluate_guarded(context, route, caller):
    config, client = context.config, context.client
    try:
        message = build_forwarded_message(context.request, config, route.public_base_url)
    except BodyTooLargeError:
        return "body-limit"
    except ForwardFormatError:
        return ClientResult(False, status=400, code="forward-format")
    except Exception as error:  # noqa: BLE001
        config.logger.warn(f"Sentomaru: falha ao montar o envelope em {route.operation}: {type(error).__name__}.")
        return ClientResult(False, status=503, code="integrity-unavailable")
    try:
        payload = {"operation": route.operation, "request": message, "context": {"subject": caller["subject"], "tenant": caller["tenant"]}}
        binding = token_binding_for_principal(config, context.principal)
        if binding:
            payload["externalTokenBindingHash"] = binding
        return client.evaluate(payload)
    except Exception as error:  # noqa: BLE001 - o cliente nunca traduz erro em permissão
        config.logger.warn(f"Sentomaru: a avaliação de {route.operation} falhou: {type(error).__name__}.")
        return ClientResult(False, status=503, code="integrity-unavailable")


def _observe_only(context, route, notices, has_proof):
    """Observe nunca bloqueia: avalia se há prova, só registra o veredito."""
    config = context.config
    if not has_proof or context.client is None:
        config.logger.warn(f"Sentomaru Observe (sem proteção): {route.operation} rodou sem prova verificável.")
        return None
    caller = _caller_for(context, route.operation, notices)
    if caller is None:
        return None
    result = _evaluate_guarded(context, route, caller)
    if result == "body-limit" or not result.ok:
        config.logger.info(f"Sentomaru Observe (sem proteção): {route.operation} sem veredito ({'body-limit' if result == 'body-limit' else result.code}).")
        return None
    config.logger.info(f"Sentomaru Observe (sem proteção): {route.operation} veredito {result.value.get('recommendedAction')}.")
    return result.value


def _step_up_proceeds(context, operation, evaluation):
    """Só True quando há um `challenge_handler` e ele responde 'proceed'. Uma requisição com id de operação assinado nunca consulta
    o gancho: o Sentomaru não admite um desafio, e nada manteria a operação com efeito único. Gancho que lança recusa."""
    config = context.config
    if not callable(config.challenge_handler):
        return False
    if isinstance(evaluation.get("operationId"), str):
        config.logger.warn(f"Sentomaru step_up para {operation} traz id de operação assinado; o gancho não é chamado.")
        return False
    try:
        reasons = list(evaluation["reasonCodes"]) if isinstance(evaluation.get("reasonCodes"), list) else []
        answer = config.challenge_handler({
            "operation": operation, "kind": CHALLENGE_STEP_UP, "reasonCodes": reasons,
            "request": context.request, "principal": context.principal,
        })
        return answer == "proceed"
    except Exception as error:  # noqa: BLE001
        config.logger.warn(f"Sentomaru step_up: o gancho falhou em {operation}: {type(error).__name__}; recusando.")
        return False
