"""Ligação de token (E-06)."""
import hashlib


def _blank(value):
    return value is None or str(value).strip() == ""


def compute_token_binding(org, app, idp_issuer, sub, token_identifier):
    """`hex(SHA-256("{org}:{app}:{idpIssuer}:{sub}:{tokenIdentifier}"))`; None se qualquer parte for vazia (um identificador
    vazio tornaria o hash estável por usuário). O token, o `sub` e o identificador nunca vão ao Sentomaru."""
    if any(_blank(p) for p in (org, app, idp_issuer, sub, token_identifier)):
        return None
    text = f"{org}:{app}:{idp_issuer}:{sub}:{token_identifier}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _first(principal, *names):
    for name in names:
        value = principal.get(name)
        if value is not None:
            return value
    return None


def token_binding_for_principal(config, principal):
    """Hash da requisição a partir das claims do principal JÁ autenticado (`sub`; `sid`, senão `jti`), ou None."""
    if not config.token_binding_idp_issuer or not isinstance(principal, dict):
        return None
    return compute_token_binding(config.org, config.app, config.token_binding_idp_issuer,
                                 _first(principal, "sub", "nameid"), _first(principal, "sid", "jti"))
