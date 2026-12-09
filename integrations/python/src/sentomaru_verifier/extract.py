"""Extração do envelope: a requisição do consumidor vira o `ForwardedMessageDto` que o servidor Sentomaru verifica.
O risco central é a fidelidade: o @target-uri e o corpo saem byte a byte como o app os assinou."""
import base64
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional

from .config import format_origin, parse_url
from .errors import BodyTooLargeError, ForwardFormatError, MissingRawBodyError

MAX_BODY_BYTES = 65536
SIGNALS_HEADER = "x-sentomaru-signals"

# Únicos cabeçalhos que saem para o Sentomaru: componentes cobertos pelo perfil RFC 9421, Signature/Signature-Input,
# Content-Type/Content-Length e os sinais observados pelo cliente. Authorization, Cookie e qualquer outro nunca saem.
FORWARDED_HEADERS = frozenset({
    "content-type", "content-length", "content-digest",
    "x-sentomaru-profile", "x-sentomaru-org", "x-sentomaru-app", "x-sentomaru-environment",
    "x-sentomaru-session", "x-sentomaru-operation",
    "signature", "signature-input", "x-sentomaru-signals",
    "x-sentomaru-operation-id", "x-sentomaru-tx-signature",
    # #507: a coordenada que o app declara, repassada como chegou (byte a byte, pode estar coberta pela assinatura) e nunca registrada.
    "x-sentomaru-location",
})


@dataclass
class Request:
    """Requisição neutra de framework que o adaptador consome.

    `url` é o request-target CRU de origem (caminho + query, com o ponto de montagem, sem decodificar).
    `headers` são pares (nome, valor) na ordem recebida, duplicatas preservadas quando o servidor as entrega.
    `body` são os bytes crus recebidos (None = o framework não os entregou)."""
    method: str
    url: str
    headers: list = field(default_factory=list)
    remote_address: Optional[str] = None
    encrypted: bool = False
    body: Optional[bytes] = None
    body_too_large: bool = False


def header_pairs(request):
    return [(str(name).lower(), str(value)) for name, value in request.headers]


def header_values(request, name):
    wanted = name.lower()
    return [value for key, value in header_pairs(request) if key == wanted]


def has_proof_headers(request):
    """Ambos Signature e Signature-Input presentes e não vazios. A validade é decidida só pelo servidor."""
    def present(name):
        return any(value.strip() != "" for value in header_values(request, name))
    return present("signature-input") and present("signature")


def _canonical_ip(address):
    try:
        ip = ipaddress.ip_address(str(address or "").split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def from_known_proxy(request, known_proxies):
    if not known_proxies:
        return False
    peer = _canonical_ip(request.remote_address)
    return peer is not None and any(_canonical_ip(p) == peer for p in known_proxies)


# request-target: só caracteres que um cliente correto já envia codificados. Qualquer outro (espaço, não-ASCII, '\', '[', '|', '"',
# '{', '#') é recusado em vez de normalizado: a prova foi assinada sobre uma forma só e a API não normaliza por nós.
_CH = r"[A-Za-z0-9\-._~!$&'()*+,;=:@/?]"
_RAW_TARGET = re.compile(r"/" + _CH[:-1] + r"]*(?:%[0-9A-Fa-f]{2}" + _CH + r"*)*")
_DOT_SEGMENT = re.compile(r"(?:^|/)(?:\.|%2[eE])(?:\.|%2[eE])?(?=/|$)")
_HOST = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?")


def _path_of(raw_target):
    at = raw_target.find("?")
    return raw_target if at < 0 else raw_target[:at]


def _target_under_public_base(public_base, raw_target):
    # Regra 4.7.0 do adaptador .NET: caminho que começa com "//" ou "/\" é referência de rede e trocaria a autoridade.
    if raw_target.startswith("//") or raw_target.startswith("/\\"):
        raise ForwardFormatError("the request path is a network-path reference")
    if not _RAW_TARGET.fullmatch(raw_target):
        raise ForwardFormatError("the request target has characters that must be percent-encoded")
    if _DOT_SEGMENT.search(_path_of(raw_target)):
        raise ForwardFormatError("the request path has dot segments")
    return public_base.origin + raw_target


def _origin_from_host(scheme, header):
    if not _HOST.fullmatch(header):
        raise ForwardFormatError("the Host is missing or malformed")
    port = None
    if header.startswith("["):
        end = header.index("]")
        try:
            host = ipaddress.IPv6Address(header[1:end]).compressed
        except ValueError:
            raise ForwardFormatError("the Host is malformed") from None
        rest = header[end + 1:]
        if rest:
            port = int(rest[1:])
    else:
        name, _, rest = header.partition(":")
        host = name.lower()
        if rest:
            port = int(rest)
    if port is not None and port > 65535:
        raise ForwardFormatError("the Host port is out of range")
    default = 443 if scheme == "https" else 80
    return format_origin(scheme, host, None if port == default else port)


def _target_from_request(request, known_proxies, raw_target):
    if not _RAW_TARGET.fullmatch(raw_target) or raw_target.startswith("//"):
        raise ForwardFormatError("the request target is not a plain origin-form path")
    if _DOT_SEGMENT.search(_path_of(raw_target)):
        raise ForwardFormatError("the request path has dot segments")
    scheme = "https" if request.encrypted else "http"
    hosts = header_values(request, "host")
    host = hosts[0].strip() if len(hosts) == 1 else ""
    if from_known_proxy(request, known_proxies):
        proto = header_values(request, "x-forwarded-proto")
        if len(proto) == 1 and proto[0].strip() == "https":
            scheme = "https"
        forwarded = header_values(request, "x-forwarded-host")
        if len(forwarded) > 1:
            raise ForwardFormatError("several X-Forwarded-Host values")
        if len(forwarded) == 1 and forwarded[0].strip() != "":
            host = forwarded[0].strip()
    return _origin_from_host(scheme, host) + raw_target


def build_target_uri(request, config, public_base_override=None):
    """@target-uri, nesta precedência: sobrescrita da rota, publicBaseUrl da configuração, a própria requisição.
    X-Forwarded-Proto/Host só valem quando o par direto está em knownProxies. Nunca reconstruído pela URL parseada:
    o caminho e a query saem como chegaram."""
    raw_target = request.url if isinstance(request.url, str) else ""
    if public_base_override:
        errors = []
        parsed = parse_url(public_base_override, "publicBaseUrl", errors)
        if parsed is None:
            raise ValueError("invalid public base URL override on the route")
        return _target_under_public_base(parsed, raw_target)
    if config.public_base_url is not None:
        return _target_under_public_base(config.public_base_url, raw_target)
    return _target_from_request(request, config.known_proxies, raw_target)


def _raw_body_of(request):
    if request.body_too_large:
        raise BodyTooLargeError()
    body = request.body
    if body is None or not isinstance(body, (bytes, bytearray, memoryview)):
        raise MissingRawBodyError()
    if len(body) > MAX_BODY_BYTES:
        raise BodyTooLargeError()
    return bytes(body)


def build_forwarded_message(request, config, public_base_override=None):
    """Monta o ForwardedMessageDto: `{method, uri, headers, body}`. Corpo em Base64 dos bytes crus; vazio é ""."""
    uri = build_target_uri(request, config, public_base_override)
    body = _raw_body_of(request)
    headers = {}
    for name, value in header_pairs(request):
        if name in FORWARDED_HEADERS:
            headers.setdefault(name, []).append(value)
    # Sinais observados pelo cliente só valem como um valor; vários são descartados (ausente = desconhecido).
    if len(headers.get(SIGNALS_HEADER, ())) > 1:
        del headers[SIGNALS_HEADER]
    return {
        "method": str(request.method or "").upper(),
        "uri": uri,
        "headers": headers,
        "body": base64.b64encode(body).decode("ascii") if body else "",
    }
