"""Adaptador de servidor Sentomaru para Python (nome provisório, não publicado).

Este pacote NÃO verifica assinatura: quem verifica a prova RFC 9421 é o servidor Sentomaru. O pacote monta o envelope da requisição do
consumidor, chama a avaliação com o token de workload e aplica a decisão (falha fechada). Só biblioteca padrão."""
from .binding import compute_token_binding, token_binding_for_principal
from .client import ClientResult, SentomaruClient, create_client, parse_retry_after
from .config import SentomaruConfig, normalize_config
from .errors import BodyTooLargeError, ForwardFormatError, MissingRawBodyError, SentomaruConfigError
from .extract import FORWARDED_HEADERS, MAX_BODY_BYTES, Request, build_forwarded_message, build_target_uri
from .instance import Sentomaru, create_sentomaru
from .pipeline import DECISION_CODES, Decision, Route, decision_code
from .relay import Relay, RelayResponse

__all__ = [
    "BodyTooLargeError", "ClientResult", "DECISION_CODES", "Decision", "FORWARDED_HEADERS", "ForwardFormatError", "MAX_BODY_BYTES", "MissingRawBodyError",
    "Relay", "RelayResponse", "Request", "Route", "Sentomaru", "SentomaruClient", "SentomaruConfig", "SentomaruConfigError",
    "build_forwarded_message", "build_target_uri", "compute_token_binding", "create_client", "create_sentomaru", "decision_code",
    "normalize_config",
    "parse_retry_after", "token_binding_for_principal",
]
__version__ = "0.1.0"
