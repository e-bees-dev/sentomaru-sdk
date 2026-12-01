"""Configuração validada e congelada. `environment` é sempre explícito (padrão `production`) e nunca é inferido de variável de
ambiente, de perfil de framework nem de modo de depuração: esquecer de configurar resulta no modo seguro."""
import dataclasses
import ipaddress
import logging
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import quote, urlsplit

from .errors import SentomaruConfigError

MAX_TIMEOUT_MS = 5 * 60 * 1000
_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_KNOWN = {
    "environment", "enabled", "disabled_acknowledged", "base_address", "public_base_url", "known_proxies", "org", "app", "env",
    "workload_token", "timeout_ms", "enrollment_timeout_ms", "fail_open", "allow_anonymous_context", "token_binding_idp_issuer",
    "subject_claims", "tenant_claims", "context_resolver", "get_principal", "authorize_caller", "challenge_handler",
    "on_decision", "logger",
}


class StdLogger:
    """Logger padrão: o módulo `logging` da biblioteca padrão (logger `sentomaru_verifier`)."""

    def __init__(self, name="sentomaru_verifier"):
        self._log = logging.getLogger(name)

    def info(self, message):
        self._log.info("%s", message)

    def warn(self, message):
        self._log.warning("%s", message)

    def error(self, message):
        self._log.error("%s", message)


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str            # minúsculo, IPv6 sem colchetes
    port: Optional[int]  # None quando é a porta padrão do esquema
    origin: str          # esquema://host[:porta], sem caminho


def _default_port(scheme):
    return 443 if scheme == "https" else 80


def format_origin(scheme, host, port):
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" + (f":{port}" if port is not None and port != _default_port(scheme) else "")


def parse_url(value, label, errors):
    """Interpreta uma URL absoluta http(s). Acrescenta erros em `errors` e devolve None quando inválida."""
    if value is None or value == "":
        return None
    text = str(value)
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
        user, password = parts.username, parts.password
    except ValueError:
        errors.append(f"{label} não é uma URL absoluta válida.")
        return None
    if scheme not in ("http", "https"):
        errors.append(f"{label} deve ser uma URL http(s).")
        return None
    if not host or any(c in text for c in " \t\r\n\\"):
        errors.append(f"{label} não é uma URL absoluta válida.")
        return None
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            errors.append(f"{label} não é uma URL absoluta válida.")
            return None
    if user or password:
        errors.append(f"{label} não pode carregar usuário ou senha.")
    shown_port = None if port is None or port == _default_port(scheme) else port
    return ParsedUrl(scheme, host.lower(), shown_port, format_origin(scheme, host.lower(), shown_port))


def _positive_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value > 0


@dataclass(frozen=True)
class SentomaruConfig:
    environment: str
    enabled: bool
    disabled_acknowledged: bool
    base_address: Optional[ParsedUrl]
    public_base_url: Optional[ParsedUrl]
    known_proxies: tuple
    org: str
    app: str
    env: str
    workload_token: Optional[str] = field(repr=False)
    timeout_ms: float
    enrollment_timeout_ms: float
    fail_open: bool
    allow_anonymous_context: bool
    token_binding_idp_issuer: Optional[str]
    subject_claims: tuple
    tenant_claims: tuple
    context_resolver: Optional[Callable[..., Any]]
    get_principal: Optional[Callable[..., Any]]
    authorize_caller: Optional[Callable[..., Any]]
    challenge_handler: Optional[Callable[..., Any]]
    on_decision: Optional[Callable[..., Any]]
    logger: Any

    @property
    def development(self):
        return self.environment == "development"

    def replace(self, **changes):
        """Cópia com campos trocados SEM revalidar (uso de teste: simula uma configuração que a partida teria recusado)."""
        return dataclasses.replace(self, **changes)


def normalize_config(**options):
    """Valida e congela a configuração. Lança SentomaruConfigError com todos os erros de uma vez.
    As mensagens citam os nomes do contrato (`failOpen`, `baseAddress`...), os mesmos dos vetores compartilhados."""
    errors = []
    for key in sorted(set(options) - _KNOWN):
        errors.append(f"opção desconhecida: '{key}'.")
    environment = options.get("environment") if options.get("environment") is not None else "production"
    if environment not in ("development", "production"):
        errors.append("environment deve ser 'development' ou 'production'.")
    dev = environment == "development"
    enabled = options.get("enabled", True)
    disabled_ack = options.get("disabled_acknowledged", False)
    fail_open = options.get("fail_open", False)
    anonymous = options.get("allow_anonymous_context", False)
    known_proxies = tuple(options.get("known_proxies") or ())
    timeout_ms = options.get("timeout_ms", 2000)
    enrollment_timeout_ms = options.get("enrollment_timeout_ms", 10000)
    token = options.get("workload_token")

    for key in ("org", "app", "env"):
        value = options.get(key)
        if not isinstance(value, str) or not _SCOPE.fullmatch(value):
            errors.append(f"{key} é obrigatório (letras, dígitos, '.', '_' e '-', até 64 caracteres).")
    for label, value in (("timeoutMs", timeout_ms), ("enrollmentTimeoutMs", enrollment_timeout_ms)):
        if not _positive_number(value):
            errors.append(f"{label} deve ser um número positivo (milissegundos).")
        elif value > MAX_TIMEOUT_MS:
            errors.append(f"{label} deve ser de no máximo 5 minutos.")
    for proxy in known_proxies:
        try:
            ipaddress.ip_address(str(proxy).split("%", 1)[0])
        except ValueError:
            errors.append(f"knownProxies: '{proxy}' não é um endereço IP.")

    base = parse_url(options.get("base_address"), "baseAddress", errors)
    public = parse_url(options.get("public_base_url"), "publicBaseUrl", errors)

    if not enabled:
        if not dev and not disabled_ack:
            errors.append("enabled=false fora de development exige disabledAcknowledged=true.")
    else:
        if anonymous and not dev:
            errors.append("allowAnonymousContext=true só é permitido em development.")
        if fail_open and not dev:
            errors.append("failOpen=true só é permitido em development.")
        if base is None:
            errors.append("baseAddress é obrigatório.")
        elif not dev and base.scheme != "https":
            errors.append("baseAddress deve usar https fora de development.")
        if not isinstance(token, str) or token.strip() == "":
            errors.append("workloadToken é obrigatório (leia do secret store, nunca de arquivo versionado).")
        if not dev and public is None and not known_proxies:
            errors.append("publicBaseUrl ou knownProxies é obrigatório fora de development.")
        if public is not None and not dev and public.scheme != "https":
            errors.append("publicBaseUrl deve usar https fora de development.")
    if errors:
        raise SentomaruConfigError(errors)

    logger = options.get("logger") or StdLogger()
    if not enabled and not dev:
        logger.error("Sentomaru DESABILITADO fora de development (disabledAcknowledged=true): toda operação protegida roda sem verificação.")
    return SentomaruConfig(
        environment=environment, enabled=bool(enabled), disabled_acknowledged=bool(disabled_ack), base_address=base,
        public_base_url=public, known_proxies=known_proxies, org=options["org"], app=options["app"], env=options["env"],
        workload_token=token, timeout_ms=timeout_ms, enrollment_timeout_ms=max(timeout_ms, enrollment_timeout_ms),
        fail_open=bool(fail_open), allow_anonymous_context=bool(anonymous),
        token_binding_idp_issuer=options.get("token_binding_idp_issuer") or None,
        subject_claims=tuple(options.get("subject_claims") or ("sub",)),
        tenant_claims=tuple(options.get("tenant_claims") or ("tenant", "tenant_id")),
        context_resolver=options.get("context_resolver"), get_principal=options.get("get_principal"),
        authorize_caller=options.get("authorize_caller"), challenge_handler=options.get("challenge_handler"),
        on_decision=options.get("on_decision"), logger=logger,
    )


def encode_component(value):
    """Mesma codificação de encodeURIComponent: só letras, dígitos e `-_.!~*'()` ficam sem escape."""
    return quote(str(value), safe="!~*'()")


def scoped_path(config, endpoint):
    """Caminho com escopo `/v1/{org}/{app}/{env}/{endpoint}` (cada parte codificada)."""
    part = encode_component
    return f"/v1/{part(config.org)}/{part(config.app)}/{part(config.env)}/{endpoint.lstrip('/')}"
