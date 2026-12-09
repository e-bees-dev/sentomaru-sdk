"""Ponta a ponta com HTTP real: servidor WSGI da biblioteca padrão (wsgiref) do "consumidor" -> adaptador -> Sentomaru falso. O ASGI é
exercitado com o protocolo ASGI conduzido à mão (sem Uvicorn: o pacote não tem dependência). NÃO fala com a API real do Sentomaru."""
import asyncio
import base64
import http.client
import json
import threading
import time
import unittest
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from helpers import SERVER_ADAPTER_VECTORS, MockSentomaru, RecordingLogger, read_json
from sentomaru_verifier import create_sentomaru
from sentomaru_verifier import asgi as asgi_adapter
from sentomaru_verifier import wsgi as wsgi_adapter

VECTORS = read_json(SERVER_ADAPTER_VECTORS)
PROOF = {"Signature-Input": 'sig1=("@method");created=1', "Signature": "sig1=:AAAA:"}


def uuid(n):
    return f"6f1c2d3e-0000-4000-8000-00000000000{n}"


def evaluation(**extra):
    return {"proofStatus": "valid", "policyStatus": "evaluated", "recommendedAction": "allow", "installationId": uuid(1), **extra}


def principal_from_header(headers):
    user = headers.get("x-test-user")
    return {"sub": user, "tenant": "tenant-1"} if user else None


class Scenario:
    """Um Sentomaru falso + o adaptador montado; `answer` é o que o falso responde a seguir."""

    def __init__(self, test, answer=None, handler=None, **overrides):
        self.answer = answer if answer is not None else {"body": evaluation()}
        self.mock = MockSentomaru(handler or (lambda record, n: self.answer))
        test.addCleanup(self.mock.close)
        self.logger = RecordingLogger()
        options = {"org": "org-a", "app": "app-a", "env": "hml", "workload_token": VECTORS["base"]["workloadToken"],
                   "environment": "development", "base_address": self.mock.url, "public_base_url": "https://consumer.example", "logger": self.logger}
        options.update(overrides)
        self.sentomaru = create_sentomaru(**options)
        self.ran = []


class WsgiScenario(Scenario):
    def __init__(self, test, route=None, **kwargs):
        super().__init__(test, **kwargs)
        self.status_for_app = 200

        def orders(environ, start_response):
            self.ran.append({"decision": environ.get(wsgi_adapter.DECISION_KEY), "body": environ["wsgi.input"].read(),
                             "raw": environ.get(wsgi_adapter.RAW_BODY_KEY)})
            start_response(f"{environ.get('HTTP_X_FORCE_STATUS', '200')} X", [("Content-Type", "text/plain")])
            return [b"ok"]

        def fallback(environ, start_response):
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"no route"]

        protected = wsgi_adapter.protect(self.sentomaru, **(route or {"operation": "submit"}))(orders)

        def routed(environ, start_response):
            if environ["PATH_INFO"].startswith("/orders"):
                return protected(environ, start_response)
            return fallback(environ, start_response)

        # A autenticação do consumidor envolve o repasse e a rota protegida: roda ANTES deles.
        def entry(environ, start_response):
            user = environ.get("HTTP_X_TEST_USER")
            if user:
                environ[wsgi_adapter.PRINCIPAL_KEY] = {"sub": user, "tenant": "tenant-1"}
            return inner(environ, start_response)

        inner = wsgi_adapter.relay(self.sentomaru, prefix="/integrity")(routed)
        app = entry

        class Quiet(WSGIRequestHandler):
            def log_message(self, *args):
                pass

        class Threaded(WSGIServer):
            def process_request(self, request, client_address):
                threading.Thread(target=self._one, args=(request, client_address), daemon=True).start()

            def _one(self, request, client_address):
                try:
                    self.finish_request(request, client_address)
                except Exception:  # noqa: BLE001 - o cliente pode abortar (413 antes de ler o corpo)
                    pass
                finally:
                    self.shutdown_request(request)

        self.server = make_server("127.0.0.1", 0, app, server_class=Threaded, handler_class=Quiet)
        threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True).start()
        test.addCleanup(lambda: (self.server.shutdown(), self.server.server_close()))
        self.port = self.server.server_address[1]

    def call(self, path, headers=None, body=b'{"v":1}', method="POST"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers={"Content-Type": "application/json", **(headers or {})})
            response = conn.getresponse()
            raw = response.read()
            return response.status, response, (json.loads(raw) if raw.startswith(b"{") else raw)
        finally:
            conn.close()


class WsgiProtected(unittest.TestCase):
    def test_faithful_envelope_raw_path_raw_body_and_the_decision_applied(self):
        s = WsgiScenario(self)
        status, _, body = s.call("/orders/1", {"x-test-user": "user-1"})
        self.assertEqual((401, {"code": "proof-required"}), (status, body))
        self.assertEqual([], s.mock.seen)

        text = '{"nome":"São João 🐝","valor":6.0}'
        status, _, _ = s.call("/orders/caf%C3%A9?q=a%20b+c", {**PROOF, "x-test-user": "user-1", "Authorization": "Bearer end-user-secret",
                                                              "Cookie": "sid=1"}, body=text.encode("utf-8"))
        self.assertEqual(200, status)
        self.assertEqual(1, len(s.ran))
        self.assertEqual(text.encode("utf-8"), s.ran[0]["body"], "a aplicação lê o mesmo corpo depois do middleware")
        self.assertEqual("verified", s.ran[0]["decision"].reason)
        (seen,) = s.mock.seen
        sent = json.loads(seen["body"])
        self.assertEqual("submit", sent["operation"])
        self.assertEqual("https://consumer.example/orders/caf%C3%A9?q=a%20b+c", sent["request"]["uri"])
        self.assertEqual(base64.b64encode(text.encode("utf-8")).decode(), sent["request"]["body"])
        self.assertEqual({"subject": "user-1", "tenant": "tenant-1"}, sent["context"])
        self.assertEqual(f"Bearer {VECTORS['base']['workloadToken']}", seen["headers"]["authorization"])
        self.assertNotIn("end-user-secret", seen["body"] + s.logger.text())
        self.assertNotIn("sid=1", seen["body"] + s.logger.text())

    def test_location_header_reaches_the_evaluation_byte_for_byte_and_never_the_log(self):
        # #507: presente, ausente e malformado; o adaptador não valida, não normaliza, não inventa e não registra.
        s = WsgiScenario(self)
        h = {**PROOF, "x-test-user": "user-1"}
        declared = '{"latitude": -23.5505,"longitude":-46.6333 , "accuracy":12.0}'
        malformed = "nao-e-json;;"
        s.call("/orders/1", {**h, "x-sentomaru-location": declared})
        s.call("/orders/1", h)
        s.call("/orders/1", {**h, "x-sentomaru-location": malformed})
        sent = [json.loads(r["body"])["request"]["headers"] for r in s.mock.seen]
        self.assertEqual([declared], sent[0]["x-sentomaru-location"])
        self.assertNotIn("x-sentomaru-location", sent[1])
        self.assertEqual([malformed], sent[2]["x-sentomaru-location"])
        self.assertNotIn("-23.5505", s.logger.text())
        self.assertNotIn("nao-e-json", s.logger.text())

    def test_no_session_deny_challenge_replay_and_outage(self):
        s = WsgiScenario(self)
        h = {**PROOF, "x-test-user": "user-1"}
        self.assertEqual("caller-context-missing", s.call("/orders/1", PROOF)[2]["code"])
        s.answer = {"body": evaluation(recommendedAction="deny", reasonCodes=["device-compromised"])}
        self.assertEqual((403, {"code": "device-compromised"}), s.call("/orders/1", h)[::2])
        s.answer = {"body": evaluation(recommendedAction="challenge", challengeKind="reattest")}
        self.assertEqual((401, {"code": "challenge-required", "challengeKind": "reattest"}), s.call("/orders/1", h)[::2])
        s.answer = {"body": evaluation(operationId="op-1", firstAdmission=False)}
        self.assertEqual(409, s.call("/orders/1", h)[0])
        s.answer = {"status": 503, "body": {"code": "store-unavailable"}}
        self.assertEqual((503, {"code": "store-unavailable"}), s.call("/orders/1", h)[::2])
        self.assertEqual([], s.ran, "a operação nunca rodou em nenhuma recusa")

    def test_body_over_64_kib_is_413_and_sentomaru_is_not_called(self):
        s = WsgiScenario(self)
        h = {**PROOF, "x-test-user": "user-1"}
        try:
            status, _, body = s.call("/orders/1", h, body=b"x" * 65537)
            self.assertEqual((413, {"code": "body-limit"}), (status, body))
        except OSError:
            pass  # o servidor encerra a conexão sem ler o corpo: também é recusa
        self.assertEqual([], s.mock.seen)
        self.assertEqual([], s.ran)
        self.assertEqual(200, s.call("/orders/1", h, body=b"x" * 65536)[0])

    def test_an_admitted_operation_id_that_ends_in_5xx_is_released(self):
        def handler(record, n):
            return {"body": evaluation(operationId="op-9", firstAdmission=True)} if record["url"].endswith("/evaluations") else {"status": 204, "raw": ""}
        s = WsgiScenario(self, handler=handler)
        h = {**PROOF, "x-test-user": "user-1"}
        self.assertEqual(200, s.call("/orders/1", {**h, "x-force-status": "200"})[0])
        time.sleep(0.1)
        self.assertEqual(0, len([r for r in s.mock.seen if r["url"].endswith("/release")]), "sucesso não libera")
        self.assertEqual(500, s.call("/orders/1", {**h, "x-force-status": "500"})[0])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not [r for r in s.mock.seen if r["url"].endswith("/release")]:
            time.sleep(0.02)
        releases = [r for r in s.mock.seen if r["url"].endswith("/release")]
        self.assertEqual(1, len(releases))
        self.assertEqual(f"/v1/org-a/app-a/hml/installations/{uuid(1)}/operations/op-9/release", releases[0]["url"])

    def test_observe_never_blocks_with_or_without_proof(self):
        s = WsgiScenario(self, route={"operation": "submit", "assurance_level": "observe"},
                         answer={"body": evaluation(recommendedAction="deny", reasonCodes=["x"])})
        self.assertEqual(200, s.call("/orders/1")[0])
        self.assertEqual(200, s.call("/orders/1", {**PROOF, "x-test-user": "user-1"})[0])
        self.assertEqual("deny", s.ran[-1]["decision"].observation["action"])

    def test_operation_comes_from_the_route_not_from_the_signed_header(self):
        s = WsgiScenario(self)
        s.call("/orders/1", {**PROOF, "x-test-user": "user-1", "X-Sentomaru-Operation": "other"})
        sent = json.loads(s.mock.seen[0]["body"])
        self.assertEqual("submit", sent["operation"])
        self.assertEqual(["other"], sent["request"]["headers"]["x-sentomaru-operation"])


class WsgiRelay(unittest.TestCase):
    def test_enrollment_and_renewal_forward_the_apps_envelope_and_map_errors(self):
        enrolled = {"installationId": uuid(1), "sessionId": uuid(2), "keyId": uuid(3), "hardwareStatus": "unknown", "attestationStatus": "notEvaluated"}
        s = WsgiScenario(self, answer={"status": 201, "body": enrolled})
        app_body = '{"challenge":"abc","publicKey":"def"}'
        status, _, body = s.call("/integrity/v1/org-a/app-a/hml/installations", {**PROOF, "x-sentomaru-session": uuid(2)}, body=app_body.encode())
        self.assertEqual((201, enrolled), (status, body))
        sent = json.loads(s.mock.seen[0]["body"])
        self.assertEqual(["request"], list(sent))
        self.assertEqual("https://consumer.example/integrity/v1/org-a/app-a/hml/installations", sent["request"]["uri"], "o ponto de montagem faz parte do URI assinado")
        self.assertEqual(base64.b64encode(app_body.encode()).decode(), sent["request"]["body"])
        self.assertEqual("/v1/org-a/app-a/hml/installations", s.mock.seen[0]["url"])

        s.answer = {"body": {"installationId": uuid(1), "keyId": uuid(3), "sessionId": uuid(2), "expiresAt": "x", "ttlSeconds": 600, "chainExpiresAt": "y"}}
        status, _, body = s.call("/integrity/v1/org-a/app-a/hml/sessions", PROOF)
        self.assertEqual((200, 600), (status, body["ttlSeconds"]))

        mapping = [
            ({"status": 422, "body": {"code": "hardware-not-proven", "attestationReason": "aaguid_mismatch"}}, 422, {"code": "hardware-not-proven", "attestationReason": "aaguid_mismatch"}),
            ({"status": 401, "body": {"code": "proof-invalid"}}, 401, {"code": "proof-invalid"}),
            ({"status": 401, "body": {"code": "workload-required"}}, 502, {"code": "sentomaru-integration-error"}),
            ({"status": 403, "body": {"code": "workload-scope"}}, 502, {"code": "sentomaru-integration-error"}),
            ({"status": 403, "body": {"code": "installation-suspended"}}, 403, {"code": "installation-suspended"}),
            ({"status": 404, "body": {"code": "route-format"}}, 502, {"code": "sentomaru-integration-error"}),
            ({"status": 500, "body": {"code": "internal-error"}}, 503, {"code": "sentomaru-unavailable"}),
            ({"status": 503, "body": {"code": "store-unavailable"}}, 503, {"code": "sentomaru-unavailable"}),
            ({"status": 409, "body": {"code": "replay"}}, 409, {"code": "replay"}),
            ({"status": 400, "body": {"code": "Not A Safe\ncode"}}, 400, {"code": "integrity-error"}),
        ]
        for upstream, expected_status, expected_body in mapping:
            s.answer = upstream
            with self.subTest(upstream=upstream):
                status, _, body = s.call("/integrity/v1/org-a/app-a/hml/installations", PROOF)
                self.assertEqual((expected_status, expected_body), (status, body))
        s.answer = {"status": 429, "body": {"code": "rate-limited"}, "headers": {"Retry-After": "17"}}
        status, response, _ = s.call("/integrity/v1/org-a/app-a/hml/installations", PROOF)
        self.assertEqual((429, "17"), (status, response.getheader("Retry-After")))

    def test_wrong_scope_disabled_and_big_body_never_call_sentomaru(self):
        s = WsgiScenario(self)
        self.assertEqual({"code": "sentomaru-env-unknown"}, s.call("/integrity/v1/org-a/app-a/prod/installations", PROOF)[2])
        try:
            status = s.call("/integrity/v1/org-a/app-a/hml/sessions", PROOF, body=b"x" * 65537)[0]
            self.assertEqual(413, status)
        except OSError:
            pass
        self.assertEqual([], s.mock.seen)
        off = WsgiScenario(self, enabled=False)
        self.assertEqual({"code": "sentomaru-disabled"}, off.call("/integrity/v1/org-a/app-a/hml/installations", PROOF)[2])
        self.assertEqual([], off.mock.seen)

    def test_challenge_needs_a_session_a_usable_caller_and_authorize_caller(self):
        challenge = {"challengeId": uuid(1), "challenge": "c", "attestationChallenge": "a", "expiresAt": "2100-01-01T00:00:00Z"}
        s = WsgiScenario(self, answer={"status": 201, "body": challenge},
                         authorize_caller=lambda caller, request: None if caller["tenant"] == "tenant-1" else {"status": 403, "body": {"code": "tenant-forbidden"}})
        self.assertEqual({"code": "authentication-required"}, s.call("/integrity/challenges")[2])
        status, _, body = s.call("/integrity/challenges", {"x-test-user": "user-1"}, body=b'{"publicKeyPem":"-----BEGIN PUBLIC KEY-----"}')
        self.assertEqual((201, challenge), (status, body))
        self.assertEqual({"subject": "user-1", "tenant": "tenant-1", "publicKeyPem": "-----BEGIN PUBLIC KEY-----"}, json.loads(s.mock.seen[0]["body"]))
        self.assertEqual({"code": "caller-context-missing"}, s.call("/integrity/challenges", {"x-test-user": "anonymous"})[2])

        none = WsgiScenario(self)
        self.assertEqual({"code": "integrity-unavailable"}, none.call("/integrity/challenges", {"x-test-user": "user-1"})[2])
        self.assertEqual([], none.mock.seen, "sem authorize_caller nenhum desafio sai")

        denied = WsgiScenario(self, authorize_caller=lambda caller, request: {"status": 403, "body": {"code": "tenant-forbidden"}})
        self.assertEqual({"code": "tenant-forbidden"}, denied.call("/integrity/challenges", {"x-test-user": "user-1"})[2])
        self.assertEqual([], denied.mock.seen)

    def test_other_requests_pass_through_the_relay(self):
        s = WsgiScenario(self)
        self.assertEqual((404, b"no route"), s.call("/elsewhere", method="GET", body=None)[::2])
        self.assertEqual(404, s.call("/integrity/unknown")[0])


def run_asgi(app, scope, chunks, receive_after=None):
    """Conduz uma requisição ASGI: devolve as mensagens enviadas pela aplicação."""
    sent = []
    queue = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)] or [{"type": "http.request", "body": b""}]

    async def receive():
        if queue:
            return queue.pop(0)
        await asyncio.sleep(3600)

    async def send(message):
        sent.append(message)

    asyncio.run(app({"type": "http", "method": "POST", "headers": [], "scheme": "http", "client": ("203.0.113.9", 5000), **scope}, receive, send))
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    headers = {k.decode(): v.decode() for m in sent if m["type"] == "http.response.start" for k, v in m["headers"]}
    return status, (json.loads(body) if body.startswith(b"{") else body), headers


class AsgiAdapter(unittest.TestCase):
    def build(self, route=None, answer=None, handler=None, **overrides):
        s = Scenario(self, answer=answer, handler=handler, **overrides)
        s.received = []

        async def orders(scope, receive, send):
            message = await receive()
            more = message.get("more_body", False)
            body = message["body"]
            while more:
                message = await receive()
                body += message["body"]
                more = message.get("more_body", False)
            s.received.append({"body": body, "decision": scope.get(asgi_adapter.DECISION_KEY)})
            status = 500 if body == b"boom" else 200
            await send({"type": "http.response.start", "status": status, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def fallback(scope, receive, send):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b"no route"})

        protected = asgi_adapter.protect(s.sentomaru, **(route or {"operation": "submit"}))(orders)

        async def routed(scope, receive, send):
            if scope["path"].startswith("/orders"):
                return await protected(scope, receive, send)
            return await fallback(scope, receive, send)
        s.app = asgi_adapter.relay(s.sentomaru, prefix="/integrity")(routed)
        return s

    def scope(self, path, user="user-1", proof=True, query=b"", raw_path=None):
        headers = [(b"signature-input", PROOF["Signature-Input"].encode()), (b"signature", PROOF["Signature"].encode())] if proof else []
        out = {"path": path, "raw_path": raw_path if raw_path is not None else path.encode(), "query_string": query, "headers": headers}
        if user:
            out[asgi_adapter.PRINCIPAL_KEY] = {"sub": user, "tenant": "tenant-1"}
        return out

    def test_envelope_raw_path_chunked_body_without_content_length_and_replay(self):
        s = self.build()
        status, body, _ = run_asgi(s.app, self.scope("/orders/café", raw_path=b"/orders/caf%C3%A9", query=b"q=a%20b+c"), [b'{"nome":"S\xc3\xa3o ', b'Jo\xc3\xa3o"}'])
        self.assertEqual((200, b"ok"), (status, body))
        self.assertEqual(b'{"nome":"S\xc3\xa3o Jo\xc3\xa3o"}', s.received[0]["body"], "o corpo é reposto à aplicação")
        sent = json.loads(s.mock.seen[0]["body"])
        self.assertEqual("https://consumer.example/orders/caf%C3%A9?q=a%20b+c", sent["request"]["uri"])
        self.assertEqual(base64.b64encode(b'{"nome":"S\xc3\xa3o Jo\xc3\xa3o"}').decode(), sent["request"]["body"])
        self.assertEqual({"subject": "user-1", "tenant": "tenant-1"}, sent["context"])
        self.assertEqual("verified", s.received[0]["decision"].reason)

    def test_refusals_proof_required_and_body_limit_in_chunks(self):
        s = self.build()
        self.assertEqual((401, {"code": "proof-required"}), run_asgi(s.app, self.scope("/orders/1", proof=False), [b"{}"])[:2])
        self.assertEqual((403, {"code": "caller-context-missing"}), run_asgi(s.app, self.scope("/orders/1", user=None), [b"{}"])[:2])
        self.assertEqual([], s.mock.seen)
        status, body, headers = run_asgi(s.app, self.scope("/orders/1"), [b"x" * 1024] * 70)
        self.assertEqual((413, {"code": "body-limit"}, "close"), (status, body, headers.get("connection")))
        self.assertEqual([], s.mock.seen, "o Sentomaru não foi chamado")
        self.assertEqual(200, run_asgi(s.app, self.scope("/orders/1"), [b"x" * 1024] * 64)[0])

    def test_denied_and_5xx_release(self):
        def handler(record, n):
            return {"body": evaluation(operationId="op-9", firstAdmission=True)} if record["url"].endswith("/evaluations") else {"status": 204, "raw": ""}
        s = self.build(handler=handler)
        self.assertEqual(500, run_asgi(s.app, self.scope("/orders/1"), [b"boom"])[0])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not [r for r in s.mock.seen if r["url"].endswith("/release")]:
            time.sleep(0.02)
        self.assertEqual(1, len([r for r in s.mock.seen if r["url"].endswith("/release")]))
        s.answer = {"body": evaluation(recommendedAction="deny", reasonCodes=["nope"])}
        s2 = self.build(answer={"body": evaluation(recommendedAction="deny", reasonCodes=["nope"])})
        self.assertEqual((403, {"code": "nope"}), run_asgi(s2.app, self.scope("/orders/1"), [b"{}"])[:2])
        self.assertEqual([], s2.received)

    def test_relay_enrollment_and_other_scopes_pass(self):
        enrolled = {"installationId": uuid(1), "sessionId": uuid(2), "keyId": uuid(3), "hardwareStatus": "unknown", "attestationStatus": "notEvaluated"}
        s = self.build(answer={"status": 201, "body": enrolled})
        status, body, _ = run_asgi(s.app, self.scope("/integrity/v1/org-a/app-a/hml/installations", user=None), [b'{"a":1}'])
        self.assertEqual((201, enrolled), (status, body))
        self.assertEqual("https://consumer.example/integrity/v1/org-a/app-a/hml/installations", json.loads(s.mock.seen[0]["body"])["request"]["uri"])
        self.assertEqual((404, {"code": "sentomaru-env-unknown"}), run_asgi(s.app, self.scope("/integrity/v1/org-a/app-a/prod/sessions", user=None), [b"{}"])[:2])
        self.assertEqual((404, b"no route"), run_asgi(s.app, self.scope("/elsewhere", user=None), [b"{}"])[:2])

    def test_non_http_scopes_pass_through(self):
        s = self.build()
        seen = []

        async def inner(scope, receive, send):
            seen.append(scope["type"])
        asyncio.run(asgi_adapter.protect(s.sentomaru, "submit")(inner)({"type": "lifespan"}, None, None))
        self.assertEqual(["lifespan"], seen)

    def test_the_event_loop_is_not_blocked_by_a_slow_sentomaru(self):
        s = self.build(handler=lambda record, n: {"body": evaluation(), "delay": 0.4})
        ticks = []

        async def main():
            async def ticker():
                for _ in range(8):
                    await asyncio.sleep(0.05)
                    ticks.append(time.monotonic())
            sent = []

            async def receive():
                return {"type": "http.request", "body": b"{}"}

            async def send(message):
                sent.append(message)
            await asyncio.gather(s.app({"type": "http", "method": "POST", **self.scope("/orders/1"), "scheme": "http"}, receive, send), ticker())
        asyncio.run(main())
        self.assertGreaterEqual(len(ticks), 6, "o laço de eventos continuou rodando durante a chamada")


if __name__ == "__main__":
    unittest.main()
