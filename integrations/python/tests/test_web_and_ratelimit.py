"""Tests for Python Shield Web parity (W-B02) + ContextRateLimiter & fail-closed resilience (W-B10/W-B15)."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading
import unittest

from sentomaru_verifier import ContextRateLimiter, WebShieldClient, pseudonymize_ref, web_device_id


class PythonWebShieldTests(unittest.TestCase):
    def test_web_device_id_and_pseudonymize_ref(self):
        d1 = web_device_id("t1", "u1", "chrome")
        d2 = web_device_id("t1", "u1", "chrome")
        self.assertEqual(d1, d2)
        self.assertTrue(d1.startswith("web-"))
        self.assertNotIn("u1", d1)
        ref = pseudonymize_ref("secret", "session", "raw-sid")
        self.assertEqual(43, len(ref))
        self.assertNotIn("raw-sid", ref)

    def test_web_device_id_and_pseudonym_match_the_vectors_shared_by_the_six_server_sdks(self):
        path = Path(__file__).resolve().parents[3] / "contracts" / "sdk" / "server-adapter-vectors-v1.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(vectors["webDeviceId"]), 7)
        refs = json.loads(path.with_name("pseudonym-ref-vectors-v1.json").read_text(encoding="utf-8"))["pseudonymizeRef"]
        self.assertGreaterEqual(len(refs), 5)
        for case in vectors["webDeviceId"]:
            self.assertEqual(case["expected"], web_device_id(*case["input"]), case["name"])
        for case in refs:
            self.assertEqual(case["expected"], pseudonymize_ref(case["key"], case["domain"], *case["parts"]), case["name"])

    def test_the_four_shield_web_flows_against_a_local_http_server(self):
        seen: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append(f"{self.command} {self.path} {self.headers.get('Authorization')}")
                body = b'{"advisory":true,"mode":"shadow","recommendation":"allow"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_DELETE = _answer

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = WebShieldClient(f"http://127.0.0.1:{server.server_port}", "o", "a", "hml", "tok")
            self.assertEqual((True, 200), client.relay_csp_report("{}"))
            self.assertEqual("200", client.evaluate_web_policy("pix", []).outcome)
            self.assertEqual(200, client.register_web_session_key({"sessionRef": "r"})[0])
            self.assertEqual(200, client.issue_web_session_nonce("r")[0])
            self.assertEqual(200, client.check_web_session_proof({"sessionRef": "r"})[0])
            self.assertEqual((True, 200), client.delete_web_session_key("a/b"))
            self.assertEqual(200, client.report_web_login_fraud("u1", "login")[0])
        finally:
            server.shutdown()
            server.server_close()
        lines = ["POST web/csp-reports", "POST web/evaluations", "POST web/session-keys", "POST web/session-nonces",
                 "POST web/session-proofs", "DELETE web/session-keys/a%2Fb", "POST fraud/evaluate"]
        self.assertEqual([line.replace(" ", " /v1/o/a/hml/") + " Bearer tok" for line in lines], seen)
        down = WebShieldClient("http://127.0.0.1:1", "o", "a", "hml", "tok", timeout_seconds=1)
        self.assertEqual((False, 0), down.delete_web_session_key("r"))

    def test_evaluate_web_policy_fail_open_and_fail_closed(self):
        seen_headers: list[dict[str, str]] = []

        def fake_open(req, timeout):
            seen_headers.append(dict(req.header_items()))
            return 503, b"unavailable"

        client = WebShieldClient(
            "https://api.example.test", "ebees", "portal", "hml", "tok",
            accept_enforce=True,
            operation_resilience={"pix_transfer": "fail-closed"},
            opener=fake_open,
        )
        open_res = client.evaluate_web_policy("web_session", [])
        self.assertFalse(open_res.requires_step_up)
        self.assertFalse(open_res.fail_closed_triggered)
        self.assertEqual("2", seen_headers[0].get("Sentomaru-web-contract"))

        closed_res = client.evaluate_web_policy("pix_transfer", [])
        self.assertTrue(closed_res.requires_step_up)
        self.assertTrue(closed_res.fail_closed_triggered)

    def test_evaluation_answer_shape_follows_the_dotnet_rule(self):
        advisory = {"advisory": True, "mode": "shadow", "recommendation": "challenge"}
        enforced = {"advisory": False, "mode": "enforce", "recommendation": "challenge", "challengeKind": "step_up",
                    "evaluatedAction": "challenge"}

        def run(body, **kwargs):
            raw = json.dumps(body).encode("utf-8")
            client = WebShieldClient("https://api.example.test", "o", "a", "hml", "tok", opener=lambda req, timeout: (200, raw), **kwargs)
            return client.evaluate_web_policy("pix_transfer", [])

        self.assertEqual("200", run(advisory).outcome)
        v2 = run(enforced, accept_enforce=True)
        self.assertEqual(("enforced", True, False), (v2.outcome, v2.requires_step_up, v2.fail_closed_triggered))
        # The enforced shape to a v1 call, a non-step_up kind, the old {enforced: true} field and incomplete bodies are not this contract.
        for body, kwargs in [(enforced, {}), ({**enforced, "challengeKind": "presence_signature"}, {"accept_enforce": True}),
                             ({"enforced": True}, {"accept_enforce": True}), ({}, {}), ({"advisory": True, "mode": "shadow"}, {}),
                             ({"advisory": True, "mode": "shadow", "recommendation": ""}, {})]:
            out = run(body, **kwargs)
            self.assertEqual(("invalid_response", 502, False, None), (out.outcome, out.status, out.requires_step_up, out.response), body)
        closed = run({"enforced": True}, operation_resilience={"pix_transfer": "fail-closed"})
        self.assertEqual(("invalid_response", True, True), (closed.outcome, closed.requires_step_up, closed.fail_closed_triggered))

    def test_report_web_login_fraud_sends_subject_label(self):
        captured: dict = {}

        def fake_open(req, timeout):
            captured.update(json.loads(req.data.decode("utf-8")))
            return 200, b'{"decision":"Allow","riskScore":0}'

        client = WebShieldClient("https://api.example.test", "ebees", "portal", "hml", "tok", opener=fake_open)
        status, data = client.report_web_login_fraud("uid-1", "web_login", subject_label="alice@example.test")
        self.assertEqual(200, status)
        self.assertEqual("Allow", data["decision"])
        self.assertEqual("alice@example.test", captured["subjectLabel"])

    def test_context_rate_limiter_observe_and_enforce(self):
        now = [100.0]
        obs = ContextRateLimiter(limit=1, window_seconds=10.0, mode="observe", clock=lambda: now[0])
        self.assertTrue(obs.check(tenant="t1", subject="u1", session="s1", operation="pix").allowed)
        second = obs.check(tenant="t1", subject="u1", session="s1", operation="pix")
        self.assertTrue(second.allowed)
        self.assertTrue(second.would_block)

        enf = ContextRateLimiter(limit=1, window_seconds=10.0, mode="enforce", clock=lambda: now[0])
        self.assertTrue(enf.check(tenant="t1", subject="u1", session="s1", operation="pix").allowed)
        blocked = enf.check(tenant="t1", subject="u1", session="s1", operation="pix")
        self.assertFalse(blocked.allowed)
        self.assertGreaterEqual(blocked.retry_after_seconds, 1)
        now[0] += 11.0
        self.assertTrue(enf.check(tenant="t1", subject="u1", session="s1", operation="pix").allowed)


if __name__ == "__main__":
    unittest.main()


class ContextRateLimiterBoundsTests(unittest.TestCase):
    def test_cap_hashed_keys_and_sweep(self):
        now = [1000.0]
        limiter = ContextRateLimiter(limit=5, window_seconds=10.0, mode="enforce", clock=lambda: now[0])
        limiter.MAX_KEYS = 50
        for i in range(50):
            self.assertTrue(limiter.check(tenant="t", subject=f"u{i}", operation="op").allowed)
        self.assertEqual(50, limiter.key_count)
        self.assertNotIn("u1", "".join(limiter._buckets))
        over = limiter.check(tenant="t", subject="new", operation="op")
        self.assertTrue(over.would_block)
        self.assertFalse(over.allowed)
        self.assertEqual(50, limiter.key_count)
        self.assertTrue(limiter.check(tenant="t", subject="u0", operation="op").allowed)
        now[0] += 11
        self.assertTrue(limiter.check(tenant="t", subject="new", operation="op").allowed)
        self.assertEqual(1, limiter.key_count)
