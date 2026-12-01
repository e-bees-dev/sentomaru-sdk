"""Cliente HTTP contra um Sentomaru falso (stdlib): Bearer, caminho com escopo, timeout, redirecionamento, mapa de erros, contrato."""
import json
import threading
import time
import unittest
from contextlib import contextmanager

from helpers import SERVER_ADAPTER_VECTORS, MockSentomaru, RecordingLogger, config_from, read_json
from sentomaru_verifier import create_client, parse_retry_after

VECTORS = read_json(SERVER_ADAPTER_VECTORS)
BASE = VECTORS["base"]


def uuid(n):
    return f"6f1c2d3e-0000-4000-8000-00000000000{n}"


EVALUATION = {"proofStatus": "valid", "policyStatus": "evaluated", "recommendedAction": "allow", "completionReceipt": {"opaque": True}}


@contextmanager
def with_mock(handler, **overrides):
    mock = MockSentomaru(handler)
    logger = RecordingLogger()
    config = config_from(BASE, {"environment": "development", "baseAddress": mock.url, "publicBaseUrl": None}, logger=logger).replace(**overrides) \
        if overrides else config_from(BASE, {"environment": "development", "baseAddress": mock.url, "publicBaseUrl": None}, logger=logger)
    try:
        yield create_client(config), mock, logger
    finally:
        mock.close()


class Evaluate(unittest.TestCase):
    def test_bearer_scoped_path_json_and_the_receipt_passes_as_it_came(self):
        with with_mock(lambda r, n: {"body": EVALUATION}) as (client, mock, _):
            request = {"operation": "submit", "request": {"method": "POST", "uri": "https://c.example/x", "headers": {}, "body": ""},
                       "context": {"subject": "s", "tenant": "t"}}
            result = client.evaluate(request)
            self.assertTrue(result.ok)
            self.assertEqual({"opaque": True}, result.value["completionReceipt"])
            (seen,) = mock.seen
            self.assertEqual(("POST", "/v1/org-a/app-a/hml/evaluations"), (seen["method"], seen["url"]))
            self.assertEqual(f"Bearer {BASE['workloadToken']}", seen["headers"]["authorization"])
            self.assertEqual("application/json", seen["headers"]["content-type"])
            self.assertEqual(request, json.loads(seen["body"]))

    def test_server_error_keeps_status_and_code_and_non_json_uses_the_status_code(self):
        cases = [
            ({"status": 403, "body": {"code": "installation-suspended", "attestationReason": "x_y"}}, 403, "installation-suspended", "x_y"),
            ({"status": 401, "raw": "not json"}, 401, "workload-required", None),
            ({"status": 403, "raw": ""}, 403, "workload-scope", None),
            ({"status": 503, "raw": "<html>"}, 503, "store-unavailable", None),
            ({"status": 500, "body": {}}, 500, "internal-error", None),
            ({"status": 429, "body": {"code": "rate-limited"}, "headers": {"Retry-After": "7"}}, 429, "rate-limited", None),
        ]
        for answer, status, code, reason in cases:
            with self.subTest(status=status, code=code), with_mock(lambda r, n, a=answer: a) as (client, _, _):
                result = client.evaluate({"operation": "submit"})
                self.assertFalse(result.ok)
                self.assertEqual((status, code, reason), (result.status, result.code, result.attestation_reason))
                if status == 429:
                    self.assertEqual(7, result.retry_after_seconds)

    def test_2xx_without_the_contract_fields_never_becomes_allow(self):
        for raw in ("", "null", "[]", "{}", '{"recommendedAction":"allow"}', "not json"):
            with self.subTest(raw=raw), with_mock(lambda r, n, raw=raw: {"raw": raw}) as (client, _, _):
                result = client.evaluate({"operation": "submit"})
                self.assertEqual((False, 500, "internal-error"), (result.ok, result.status, result.code))

    def test_timeout_and_network_failure_are_503_store_unavailable_without_free_text(self):
        with with_mock(lambda r, n: {"hang": True}, timeout_ms=100, enrollment_timeout_ms=100) as (client, _, logger):
            started = time.monotonic()
            result = client.evaluate({"operation": "submit"})
            self.assertLess(time.monotonic() - started, 3)
            self.assertEqual((False, 503, "store-unavailable"), (result.ok, result.status, result.code))
            self.assertNotIn(BASE["workloadToken"], logger.text())
        config = config_from(BASE, {"environment": "development", "baseAddress": "http://127.0.0.1:1", "publicBaseUrl": None})
        result = create_client(config).evaluate({"operation": "submit"})
        self.assertEqual((False, 503, "store-unavailable"), (result.ok, result.status, result.code))

    def test_total_deadline_covers_a_slow_response_not_only_each_socket_operation(self):
        # Cabeçalhos a tempo, corpo em conta-gotas (1 byte a cada 150 ms, 2 s no total): cada leitura cabe no prazo de 300 ms, o total não.
        with with_mock(lambda r, n: {"drip": (14, 0.15)}, timeout_ms=300, enrollment_timeout_ms=300) as (client, _, _):
            started = time.monotonic()
            result = client.evaluate({"operation": "submit"})
            self.assertLess(time.monotonic() - started, 1.0)
            self.assertEqual((False, 503, "store-unavailable"), (result.ok, result.status, result.code))

    def test_dns_resolution_has_the_deadline_and_a_hostname_still_connects(self):
        import socket
        from unittest import mock
        release = threading.Event()
        real = socket.getaddrinfo

        def stuck(host, *args, **kwargs):
            if host == "sentomaru.invalid":
                release.wait(10)
            return real(host, *args, **kwargs)
        config = config_from(BASE, {"environment": "development", "baseAddress": "http://sentomaru.invalid:8080", "publicBaseUrl": None,
                                    "timeoutMs": 300, "enrollmentTimeoutMs": 300})
        try:
            with mock.patch.object(socket, "getaddrinfo", stuck):
                started = time.monotonic()
                result = create_client(config).evaluate({"operation": "submit"})
                self.assertLess(time.monotonic() - started, 1.0)
                self.assertEqual((False, 503, "store-unavailable"), (result.ok, result.status, result.code))
        finally:
            release.set()
        with with_mock(lambda r, n: {"body": EVALUATION}) as (_, mock_server, _):
            port = mock_server.url.rsplit(":", 1)[1]
            named = config_from(BASE, {"environment": "development", "baseAddress": f"http://localhost:{port}", "publicBaseUrl": None})
            self.assertTrue(create_client(named).evaluate({"operation": "submit"}).ok, "nome resolvido, com fallback entre endereços")
            self.assertEqual(f"localhost:{port}", mock_server.seen[0]["headers"]["host"])

    def test_redirect_is_refused_and_the_workload_token_never_follows_the_location(self):
        other = MockSentomaru(lambda r, n: {"body": EVALUATION})
        try:
            with with_mock(lambda r, n: {"status": 307, "headers": {"Location": f"{other.url}/steal"}, "body": {}}) as (client, _, _):
                result = client.evaluate({"operation": "submit"})
                self.assertEqual((False, 503), (result.ok, result.status))
            self.assertEqual([], other.seen, "nada chegou ao destino do redirecionamento")
        finally:
            other.close()

    def test_a_response_over_one_mib_is_not_read(self):
        with with_mock(lambda r, n: {"raw": '{"x":"' + "a" * (1024 * 1024 + 10) + '"}'}) as (client, _, _):
            result = client.evaluate({"operation": "submit"})
            self.assertEqual((False, 500, "internal-error"), (result.ok, result.status, result.code))


class RelayCalls(unittest.TestCase):
    def test_enrollment_waits_the_long_timeout_and_evaluation_the_short_one(self):
        enrolled = {"installationId": uuid(1), "sessionId": uuid(2), "keyId": uuid(3), "hardwareStatus": "unknown", "attestationStatus": "notEvaluated"}
        with with_mock(lambda r, n: {"status": 201, "body": enrolled, "delay": 0.3}, timeout_ms=100, enrollment_timeout_ms=3000) as (client, _, _):
            self.assertEqual(503, client.evaluate({}).status)
            self.assertTrue(client.complete_enrollment({"request": {}}).ok)

    def test_out_of_contract_fields_are_dropped_and_incomplete_answers_are_502(self):
        enrolled = {"installationId": uuid(1), "sessionId": uuid(2), "keyId": uuid(3), "subject": "s", "tenant": "t",
                    "hardwareStatus": "unknown", "attestationStatus": "notEvaluated", "surprise": "x"}
        with with_mock(lambda r, n: {"status": 201, "body": enrolled}) as (client, mock, _):
            result = client.complete_enrollment({"request": {"method": "POST"}})
            self.assertTrue(result.ok)
            self.assertEqual(201, result.status)
            self.assertNotIn("surprise", result.value)
            self.assertEqual("/v1/org-a/app-a/hml/installations", mock.seen[0]["url"])
        bad = [{**enrolled, "installationId": "00000000-0000-0000-0000-000000000000"}, {k: v for k, v in enrolled.items() if k != "keyId"},
               {**enrolled, "attestationStatus": "trusted"}, {**enrolled, "hardwareStatus": " "}]
        for body in bad:
            with self.subTest(body=body), with_mock(lambda r, n, b=body: {"status": 201, "body": b}) as (client, _, _):
                r = client.complete_enrollment({"request": {}})
                self.assertEqual((False, 502, "invalid-response"), (r.ok, r.status, r.code))
        renewal = {"installationId": uuid(1), "keyId": uuid(3), "sessionId": uuid(2), "expiresAt": "2100-01-01T00:00:00Z", "ttlSeconds": 600,
                   "chainExpiresAt": "2100-01-02T00:00:00Z"}
        with with_mock(lambda r, n: {"body": renewal}) as (client, mock, _):
            self.assertEqual(renewal, client.renew_session({"request": {}}).value)
            self.assertEqual("/v1/org-a/app-a/hml/sessions", mock.seen[0]["url"])
        for ttl in (0, 86401, 1.5, "600", True):
            with self.subTest(ttl=ttl), with_mock(lambda r, n, t=ttl: {"body": {**renewal, "ttlSeconds": t}}) as (client, _, _):
                self.assertEqual(502, client.renew_session({"request": {}}).status)

    def test_challenge_and_operation_release_use_the_contract_paths(self):
        challenge = {"challengeId": uuid(1), "challenge": "c", "attestationChallenge": "a", "expiresAt": "2100-01-01T00:00:00Z"}
        with with_mock(lambda r, n: {"status": 201, "body": challenge}) as (client, mock, _):
            self.assertTrue(client.issue_challenge({"subject": "s", "tenant": "t"}).ok)
            self.assertEqual("/v1/org-a/app-a/hml/challenges", mock.seen[0]["url"])
        with with_mock(lambda r, n: {"status": 204, "raw": ""}) as (client, mock, _):
            self.assertTrue(client.release_operation(uuid(1), "op/1 ?x").ok)
            self.assertEqual(f"/v1/org-a/app-a/hml/installations/{uuid(1)}/operations/op%2F1%20%3Fx/release", mock.seen[0]["url"])


class RetryAfter(unittest.TestCase):
    def test_delta_http_date_limits_and_garbage(self):
        now = 1795003200.0  # 2026-11-18T12:00:00Z
        self.assertEqual(7, parse_retry_after("7", now))
        self.assertEqual(1, parse_retry_after("0", now))
        self.assertEqual(86400, parse_retry_after("999999", now))
        self.assertEqual(30, parse_retry_after("Wed, 18 Nov 2026 12:00:30 GMT", now))
        self.assertIsNone(parse_retry_after("Wed, 18 Nov 2026 11:00:00 GMT", now))
        self.assertIsNone(parse_retry_after("soon", now))
        self.assertIsNone(parse_retry_after(None, now))
        self.assertIsNone(parse_retry_after("٣", now), "dígito não ASCII não conta")


if __name__ == "__main__":
    unittest.main()
