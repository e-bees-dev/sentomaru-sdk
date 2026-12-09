"""Conferência offline do recibo de presença web (Plano 46 / W-B02, paridade com o Sentomaru.AspNetCore).

A asserção WebAuthn quem confere é o servidor Sentomaru. Aqui só se confere o RECIBO que o servidor emitiu, com a chave pública do Trust já
publicada (ECDSA P-256, SHA-256, assinatura IEEE P1363 de 64 bytes), sem segredo nenhum. O formato da mensagem, a comparação e o base64url
canônico são só biblioteca padrão; a verificação da assinatura usa o extra opcional ``receipt`` (``cryptography``, fixado com hash em
``requirements-receipt.lock``). A instalação base continua sem dependência.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Callable, Mapping, Optional, Union

PRESENCE_RECEIPT_SCHEMA = "sentomaru-web-presence-receipt/2"

_REF = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_OPERATION = re.compile(r"[a-z0-9._-]{1,64}")
_SCOPE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}")
_RP_ID = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
_KEY_ID = re.compile(r"[a-z0-9][a-z0-9.-]{0,79}")
_B64URL = re.compile(r"[A-Za-z0-9_-]+")
# The largest verifiedAt the other ports accept (2^53 - 1, the JavaScript safe integer).
_MAX_VERIFIED_AT = 2**53 - 1


class ReceiptDependencyMissing(RuntimeError):
    """``verify_presence_receipt`` needs the optional ``receipt`` extra (``cryptography``)."""


def _full(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def canonical_base64url(text: Any, length: int) -> bool:
    """base64url sem preenchimento, exatamente ``length`` bytes, e canônico (os bits baixos do último caractere zerados)."""
    if not isinstance(text, str) or len(text) != (length * 4 + 2) // 3 or not _full(_B64URL, text):
        return False
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return False
    return len(raw) == length and base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == text


def presence_receipt_message(receipt: Any) -> Optional[bytes]:
    """Os bytes que a chave do Trust assinou: os 12 membros unidos por LF, sem LF final. ``None`` fora da v2 ou de formato."""
    if not isinstance(receipt, Mapping):
        return None
    r = receipt
    verified_at = r.get("verifiedAt")
    if (r.get("schema") != PRESENCE_RECEIPT_SCHEMA or not _full(_SCOPE, r.get("scope")) or not _full(_REF, r.get("subjectRef"))
            or not _full(_OPERATION, r.get("operation")) or not _full(_REF, r.get("operationId"))
            or not canonical_base64url(r.get("payloadDigest"), 32) or not canonical_base64url(r.get("nonce"), 16)
            or not canonical_base64url(r.get("credentialIdSha256"), 32) or type(r.get("userVerified")) is not bool
            or not isinstance(r.get("rpId"), str) or len(r["rpId"]) > 253 or not _full(_RP_ID, r["rpId"])
            or not _full(_KEY_ID, r.get("keyId"))
            or type(verified_at) is not int or verified_at < 0 or verified_at > _MAX_VERIFIED_AT):
        return None
    return "\n".join([r["schema"], r["scope"], r["subjectRef"], r["operation"], r["operationId"], r["payloadDigest"], r["nonce"],
                      r["credentialIdSha256"], "uv" if r["userVerified"] else "up", r["rpId"], str(verified_at), r["keyId"]]).encode("utf-8")


def verify_presence_receipt(receipt: Any, public_key: Union[str, Callable[[str], Optional[str]], None]) -> bool:
    """Confere o recibo com a chave pública do Trust do ``keyId`` dele (PEM de ``/.well-known/sentomaru-trust-keys/keys/{keyId}.pub``).

    ``public_key`` é o PEM, ou uma função ``keyId -> PEM | None`` (só a chave que o próprio recibo nomeia confere). Falso para qualquer
    outra entrada; não lança por causa da entrada. Lança ``ReceiptDependencyMissing`` se o extra ``receipt`` não estiver instalado.
    Prova que o servidor Sentomaru emitiu o recibo, não que é recente nem desta operação: compare ``verifiedAt`` com a sua janela e use
    ``presence_receipt_matches``.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ReceiptDependencyMissing("install the optional extra: sentomaru-verifier-prov[receipt] (requirements-receipt.lock)") from exc
    message = presence_receipt_message(receipt)
    if message is None or not canonical_base64url(receipt.get("signature"), 64):
        return False
    pem = public_key
    if callable(public_key):
        try:
            pem = public_key(receipt["keyId"])
        except Exception:
            return False
    if not isinstance(pem, str) or not pem.strip():
        return False
    try:
        key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        return False
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return False
    raw = base64.urlsafe_b64decode(receipt["signature"] + "=" * (-len(receipt["signature"]) % 4))
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        key.verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def presence_receipt_matches(receipt: Any, *, scope: str, subject_ref: str, operation: str, operation_id: str, payload_digest: str) -> bool:
    """O recibo é deste escopo (``org/app/env``), conta, operação, id e resumo (comparação exata). Sozinho não prova nada."""
    return (isinstance(receipt, Mapping) and receipt.get("scope") == scope and receipt.get("subjectRef") == subject_ref
            and receipt.get("operation") == operation and receipt.get("operationId") == operation_id
            and receipt.get("payloadDigest") == payload_digest)
