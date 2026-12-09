"""Adaptador de servidor Sentomaru para Python (nome provisório, não publicado).

Este pacote NÃO verifica assinatura: quem verifica a prova RFC 9421 é o servidor Sentomaru. O pacote monta o envelope da requisição do
consumidor, chama a avaliação com o token de workload e aplica a decisão (falha fechada). Só biblioteca padrão."""
from .binding import compute_token_binding, token_binding_for_principal
from .client import ClientResult, SentomaruClient, create_client, parse_retry_after
from .config import SentomaruConfig, normalize_config
from .errors import BodyTooLargeError, ForwardFormatError, MissingRawBodyError, SentomaruConfigError
from .extract import FORWARDED_HEADERS, MAX_BODY_BYTES, Request, build_forwarded_message, build_target_uri
from .instance import Sentomaru, create_sentomaru
from .llm_guardrails import (MAX_JSON_DEPTH, MAX_JSON_STRINGS, LlmGuardrailResult, evaluate_mcp_tool_call, inspect_llm_json,
                             inspect_llm_text, looks_like_prompt_injection)
from .presence import (PRESENCE_RECEIPT_SCHEMA, ReceiptDependencyMissing, canonical_base64url, presence_receipt_matches,
                       presence_receipt_message, verify_presence_receipt)
from .pipeline import DECISION_CODES, Decision, Route, decision_code
from .relay import Relay, RelayResponse
from .web import (ContextRateLimiter, RateLimitDecision, WebPolicyOutcome, WebShieldClient, anti_ato_web_signals, edge_web_signals,
                  is_advisory_answer, is_enforced_answer, leaked_credential_signal, pseudonymize_ref, web_device_id)

__all__ = [
    "BodyTooLargeError", "ClientResult", "DECISION_CODES", "Decision", "FORWARDED_HEADERS", "ForwardFormatError", "MAX_BODY_BYTES", "MissingRawBodyError",
    "Relay", "RelayResponse", "Request", "Route", "Sentomaru", "SentomaruClient", "SentomaruConfig", "SentomaruConfigError",
    "build_forwarded_message", "build_target_uri", "compute_token_binding", "create_client", "create_sentomaru", "decision_code",
    "normalize_config",
    "parse_retry_after", "token_binding_for_principal",
    "ContextRateLimiter", "RateLimitDecision", "WebPolicyOutcome", "WebShieldClient", "pseudonymize_ref", "web_device_id",
    "anti_ato_web_signals", "edge_web_signals", "is_advisory_answer", "is_enforced_answer", "leaked_credential_signal",
    "LlmGuardrailResult", "MAX_JSON_DEPTH", "MAX_JSON_STRINGS", "evaluate_mcp_tool_call", "inspect_llm_json", "inspect_llm_text",
    "looks_like_prompt_injection",
    "PRESENCE_RECEIPT_SCHEMA", "ReceiptDependencyMissing", "canonical_base64url", "presence_receipt_matches", "presence_receipt_message",
    "verify_presence_receipt",
]
__version__ = "0.1.0"
