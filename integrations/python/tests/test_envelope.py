"""Camada A: o envelope que o adaptador monta a partir da requisição do consumidor é o que o app assinou. Usa os vetores compartilhados do
SDK (verification/sdk/vectors/sdk-vectors-v1.json) e VERIFICA a assinatura ECDSA P-256 sobre a base RFC 9421 reconstruída só do envelope
(o que o servidor Sentomaru faz). Sem a prova de corpo/URL/cabeçalho byte a byte, o servidor recusa."""
import base64
import hashlib
import re
import unittest
from urllib.parse import urlsplit

import p256
from helpers import SDK_VECTORS, RecordingLogger, read_json
from sentomaru_verifier import FORWARDED_HEADERS, BodyTooLargeError, MissingRawBodyError, Request, build_forwarded_message, normalize_config

FILE = read_json(SDK_VECTORS)
KEY = p256.public_key_from_spki(base64.b64decode(FILE["pythonPublicKeySpki"]))
POSITIVES = [v for v in FILE["vectors"] if v["kind"] == "positive"]


def config_for(public_base):
    return normalize_config(environment="development", base_address="http://127.0.0.1:1", public_base_url=public_base, org="org-a",
                            app="app-a", env="hml", workload_token="t", logger=RecordingLogger())


def signature_base(message):
    """Base de assinatura RFC 9421 a partir do envelope (método, @target-uri, cabeçalhos) e do Signature-Input."""
    params = message["headers"]["signature-input"][0].removeprefix("sig1=")
    components = re.findall(r'"([^"]+)"', params[1:params.index(")")])
    lines = []
    for name in components:
        if name == "@method":
            lines.append(f'"@method": {message["method"]}')
        elif name == "@target-uri":
            lines.append(f'"@target-uri": {message["uri"]}')
        else:
            lines.append(f'"{name}": {", ".join(message["headers"][name])}')
    lines.append(f'"@signature-params": {params}')
    return "\n".join(lines)


def signature_of(message):
    return base64.b64decode(re.fullmatch(r"sig1=:(.+):", message["headers"]["signature"][0]).group(1))


def build(vector, url=None, body=None, mutate_headers=None):
    target = urlsplit(vector["input"]["targetUri"])
    origin = f"{target.scheme}://{target.netloc}"
    headers = list(vector["input"]["headers"].items())
    headers += [("Content-Digest", vector["expected"]["contentDigest"]), ("Signature-Input", vector["python"]["signatureInput"]),
                ("Signature", vector["python"]["signature"]), ("Authorization", "Bearer x"), ("Cookie", "c=1")]
    request = Request(vector["input"]["method"], url or vector["input"]["targetUri"][len(origin):], headers,
                      body=body if body is not None else base64.b64decode(vector["input"]["body"]))
    return build_forwarded_message(request, config_for(origin))


class EnvelopeFidelity(unittest.TestCase):
    def test_the_file_has_the_cases_we_expect(self):
        self.assertGreaterEqual(len(POSITIVES), 40)
        self.assertTrue(any(v["route"] == "enrollment" for v in POSITIVES) and any(v["route"] == "evaluation" for v in POSITIVES))

    def test_envelope_reproduces_uri_body_headers_and_the_signature_checks(self):
        for v in POSITIVES:
            with self.subTest(v["id"]):
                message = build(v)
                self.assertEqual(v["input"]["targetUri"], message["uri"])
                self.assertEqual(v["input"]["method"], message["method"])
                self.assertEqual(v["input"]["body"], message["body"])
                for name in message["headers"]:
                    self.assertIn(name, FORWARDED_HEADERS)
                self.assertNotIn("authorization", message["headers"])
                self.assertNotIn("cookie", message["headers"])
                for name, value in v["input"]["headers"].items():
                    self.assertEqual([value], message["headers"][name.lower()])
                # O que o servidor faz com o envelope:
                digest = "sha-256=:" + base64.b64encode(hashlib.sha256(base64.b64decode(message["body"])).digest()).decode() + ":"
                self.assertEqual(v["expected"]["contentDigest"], digest, "Content-Digest do corpo encaminhado")
                self.assertEqual(base64.b64decode(v["expected"]["signatureBase"]).decode(), signature_base(message))
                self.assertTrue(p256.verify(KEY, signature_base(message).encode(), signature_of(message)), "assinatura ECDSA P-256 confere")

    def test_one_changed_byte_breaks_the_signature_so_the_check_is_not_vacuous(self):
        v = next(x for x in POSITIVES if x["id"] == "op-signed-signals")
        valid = lambda m: p256.verify(KEY, signature_base(m).encode(), signature_of(m))  # noqa: E731
        self.assertTrue(valid(build(v)))
        self.assertFalse(valid(build(v, url="/p0/org-a/app-a/hml/operations/submit?channel=fielD")))
        message = build(v)
        message["headers"]["x-sentomaru-operation"] = ["other"]
        self.assertFalse(valid(message))
        other = "sha-256=:" + base64.b64encode(hashlib.sha256(b'{"value":4}').digest()).decode() + ":"
        self.assertNotEqual(v["expected"]["contentDigest"], other)
        tampered = signature_of(build(v))
        self.assertFalse(p256.verify(KEY, signature_base(build(v)).encode(), tampered[:-1] + bytes([tampered[-1] ^ 1])))

    def test_empty_body_is_empty_string_and_binary_and_utf8_go_byte_by_byte(self):
        config = config_for("https://consumer.example")
        send = lambda body: build_forwarded_message(Request("post", "/x", [], body=body), config)  # noqa: E731
        self.assertEqual("", send(b"")["body"])
        self.assertEqual("POST", send(b"")["method"])
        binary = bytes(range(256))
        self.assertEqual(binary, base64.b64decode(send(binary)["body"]))
        utf8 = '{"nome":"São João 🐝"}'.encode("utf-8")
        self.assertEqual(utf8, base64.b64decode(send(utf8)["body"]))
        self.assertEqual(binary, base64.b64decode(send(bytearray(binary))["body"]))

    def test_body_over_64_kib_missing_body_and_duplicate_headers(self):
        config = config_for("https://consumer.example")
        base = {"method": "POST", "url": "/x", "headers": []}
        self.assertGreater(len(build_forwarded_message(Request(**base, body=bytes(65536)), config)["body"]), 0)
        with self.assertRaises(BodyTooLargeError):
            build_forwarded_message(Request(**base, body=bytes(65537)), config)
        with self.assertRaises(BodyTooLargeError):
            build_forwarded_message(Request(**base, body=b"x", body_too_large=True), config)
        with self.assertRaises(MissingRawBodyError):
            build_forwarded_message(Request(**base), config)
        with self.assertRaises(MissingRawBodyError):
            build_forwarded_message(Request(**base, body="texto"), config)
        dup = build_forwarded_message(Request("POST", "/x", [("X-Sentomaru-Signals", "a"), ("x-sentomaru-signals", "b"),
                                                            ("X-Sentomaru-Org", "o1"), ("X-Sentomaru-Org", "o2")], body=b""), config)
        self.assertNotIn("x-sentomaru-signals", dup["headers"])
        self.assertEqual(["o1", "o2"], dup["headers"]["x-sentomaru-org"])
        one = build_forwarded_message(Request("POST", "/x", [("X-Sentomaru-Signals", "a")], body=b""), config)
        self.assertEqual(["a"], one["headers"]["x-sentomaru-signals"])


if __name__ == "__main__":
    unittest.main()
