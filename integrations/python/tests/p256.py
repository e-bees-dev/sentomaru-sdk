"""Verificação ECDSA P-256 (SHA-256) em Python puro, SÓ para teste: a biblioteca padrão não tem ECDSA e o pacote não pode ter dependência.
O adaptador nunca verifica assinatura; aqui o teste faz o que o servidor Sentomaru faz com o envelope, para provar que o envelope é fiel."""
import hashlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def _mul(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def public_key_from_spki(der):
    """SPKI de P-256: os últimos 65 bytes são o ponto não comprimido 04||X||Y."""
    point = der[-65:]
    assert point[0] == 4
    x, y = int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")
    assert (y * y - (x * x * x + A * x + 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B)) % P == 0, "ponto fora da curva"
    return x, y


def verify(public_key, message, signature_p1363):
    if len(signature_p1363) != 64:
        return False
    r, s = int.from_bytes(signature_p1363[:32], "big"), int.from_bytes(signature_p1363[32:], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, N)
    point = _add(_mul(z * w % N, (GX, GY)), _mul(r * w % N, public_key))
    return point is not None and point[0] % N == r
