"""Camadas B (decisão), C (configuração), E (@target-uri e negativos) e a ligação de token: dados neutros em
contracts/sdk/server-adapter-vectors-v1.json, os mesmos que os demais portes leem."""
import dataclasses
import os
import unittest
from unittest import mock

from helpers import (OPTION_NAMES, SERVER_ADAPTER_VECTORS, RecordingLogger, config_from, neutral_request, read_json, options_from)
from sentomaru_verifier import (ClientResult, ForwardFormatError, Request, Route, SentomaruConfigError, build_target_uri, compute_token_binding,
                                normalize_config)
from sentomaru_verifier.pipeline import Context, Notices, decide

VECTORS = read_json(SERVER_ADAPTER_VECTORS)
HANDLERS = {
    "proceed": lambda ctx: "proceed",
    "refuse": lambda ctx: "refuse",
    "throw": lambda ctx: (_ for _ in ()).throw(RuntimeError("hook boom")),
}


def route_of(data):
    return Route(
        operation=data["operation"], assurance_level=data.get("assuranceLevel"),
        allow_operation_replay=data.get("allowOperationReplay", False),
    )


def config_for(vector_config, logger):
    vector_config = dict(vector_config or {})
    bypass = vector_config.pop("bypassValidation", None)
    handler = vector_config.pop("challengeHandler", None)
    config = config_from(VECTORS["base"], vector_config, logger=logger)
    changes = {OPTION_NAMES[k]: v for k, v in (bypass or {}).items()}
    if handler:
        changes["challenge_handler"] = HANDLERS[handler]
    return config.replace(**changes) if changes else config


def request_of(data):
    data = data or {}
    return neutral_request(
        url=data.get("url", "/api/ops"), proof=data.get("proof", "both"), body_bytes=data.get("bodyBytes", 1),
    )


def result_of(evaluate):
    return ClientResult(
        ok=evaluate["ok"], value=evaluate.get("value"), status=evaluate.get("status", 200), code=evaluate.get("code"),
    )


class FakeClient:
    def __init__(self, answer=None, fails=False):
        self.calls = []
        self._answer = answer
        self._fails = fails

    def evaluate(self, payload):
        self.calls.append(payload)
        if self._fails:
            raise RuntimeError("network boom")
        if self._answer is None:
            raise AssertionError("must not be called")
        return self._answer


class DecisionTable(unittest.TestCase):
    def test_decision_vectors(self):
        self.assertGreaterEqual(len(VECTORS["decisions"]), 50)
        for v in VECTORS["decisions"]:
            with self.subTest(v["id"]):
                logger = RecordingLogger()
                config = config_for(v.get("config"), logger)
                evaluate = v.get("evaluate")
                client = FakeClient(None if evaluate is None else result_of(evaluate) if not evaluate.get("throws") else None,
                                    fails=bool(evaluate and evaluate.get("throws")))
                decision = decide(Context(config, client, Notices(), request_of(v.get("request")), v.get("principal")), route_of(v["route"]))
                expect = v["expect"]
                self.assertEqual(expect["kind"], decision.kind)
                if expect["kind"] == "proceed":
                    self.assertEqual(expect["reason"], decision.reason)
                else:
                    self.assertEqual(expect["status"], decision.status_code)
                    self.assertEqual(expect["error"], decision.error)
                if expect.get("evaluationHas"):
                    self.assertTrue(decision.evaluation[expect["evaluationHas"]], "o recibo segue como campo opaco")
                # Nunca vazam: Authorization, Cookie, token de workload, sujeito.
                everything = logger.text() + repr(client.calls)
                for secret in ("user-secret-token", "session=secret", VECTORS["base"]["workloadToken"]):
                    self.assertNotIn(secret, everything)
                self.assertNotIn("user-1", logger.text(), "o sujeito não vai a log")
                self.assertLessEqual(len(client.calls), 1)
                for call in client.calls:
                    self.assertEqual(v["route"]["operation"], call["operation"], "a operação é a da rota")
                    self.assertEqual(["body", "headers", "method", "uri"], sorted(call["request"]))
                    self.assertNotIn("authorization", call["request"]["headers"])
                    self.assertNotIn("cookie", call["request"]["headers"])

    def test_no_call_without_proof_caller_or_envelope(self):
        for vid in ("proof-absent", "proof-only-signature", "proof-blank", "no-principal", "principal-reserved-anonymous",
                    "evaluation-forward-format", "evaluation-body-limit"):
            v = next(d for d in VECTORS["decisions"] if d["id"] == vid)
            client = FakeClient(ClientResult(True, {}))
            decide(Context(config_for(v.get("config"), RecordingLogger()), client, Notices(), request_of(v["request"]), v.get("principal")),
                   route_of(v["route"]))
            self.assertEqual([], client.calls, vid)

    def test_no_client_is_503_integrity_unavailable(self):
        decision = decide(Context(config_from(VECTORS["base"]), None, Notices(), neutral_request(), {"sub": "u", "tenant": "t"}), Route("submit"))
        self.assertEqual((503, {"code": "integrity-unavailable"}), (decision.status_code, decision.error))

    def test_signals_binding_and_scope_follow_in_the_call(self):
        config = config_from(VECTORS["base"], {"tokenBindingIdpIssuer": "https://idp.example"})
        client = FakeClient(ClientResult(True, {"proofStatus": "valid", "policyStatus": "e", "recommendedAction": "allow"}))
        request = neutral_request(headers=[("X-Sentomaru-Signals", '{"a":1}'), ("X-Sentomaru-Signals", '{"a":2}'),
                                           ("X-Sentomaru-Operation", "ignored-header")])
        decide(Context(config, client, Notices(), request, {"sub": "user-1", "tenant": "tenant-1", "sid": "sid-1"}), Route("submit"))
        (sent,) = client.calls
        self.assertEqual(compute_token_binding("org-a", "app-a", "https://idp.example", "user-1", "sid-1"), sent["externalTokenBindingHash"])
        self.assertEqual({"subject": "user-1", "tenant": "tenant-1"}, sent["context"])
        self.assertNotIn("x-sentomaru-signals", sent["request"]["headers"], "dois valores de sinais são descartados")
        self.assertEqual("submit", sent["operation"], "a operação vem da rota, não do cabeçalho")
        self.assertNotIn("user-1", repr(sent["externalTokenBindingHash"]))

    def test_token_binding_absent_without_idp_or_claims(self):
        for issuer, principal in ((None, {"sub": "u", "tenant": "t", "sid": "s"}), ("https://idp.example", {"sub": "u", "tenant": "t"})):
            config = config_from(VECTORS["base"], {"tokenBindingIdpIssuer": issuer})
            client = FakeClient(ClientResult(True, {"proofStatus": "valid", "policyStatus": "e", "recommendedAction": "allow"}))
            decide(Context(config, client, Notices(), neutral_request(), principal), Route("submit"))
            self.assertNotIn("externalTokenBindingHash", client.calls[0])

    def test_step_up_hook_gets_the_context_and_is_called_once(self):
        calls = []

        def handler(ctx):
            calls.append(ctx)
            return "proceed"
        config = config_from(VECTORS["base"]).replace(challenge_handler=handler)
        client = FakeClient(ClientResult(True, {"proofStatus": "valid", "policyStatus": "e", "recommendedAction": "challenge",
                                                "challengeKind": "step_up", "reasonCodes": ["r1"]}))
        decision = decide(Context(config, client, Notices(), neutral_request(), {"sub": "u", "tenant": "t"}), Route("submit"))
        self.assertEqual("step_up_proceeded", decision.reason)
        self.assertTrue(decision.step_up_proceeded)
        self.assertEqual(1, len(calls))
        self.assertEqual(("submit", ["r1"]), (calls[0]["operation"], calls[0]["reasonCodes"]))

    def test_decision_metric_carries_only_operation_outcome_status_code(self):
        seen = []
        config = config_from(VECTORS["base"]).replace(on_decision=seen.append)
        decide(Context(config, None, Notices(), neutral_request(proof="none"), None), Route("submit"))
        self.assertEqual([{"operation": "submit", "outcome": "refused", "status": 503, "code": "integrity-unavailable"}], seen)
        broken = config.replace(on_decision=lambda e: 1 / 0)
        self.assertEqual(503, decide(Context(broken, None, Notices(), neutral_request(), None), Route("submit")).status_code)

    def test_local_refusal_metric_counts_by_closed_code(self):
        seen = []
        config = config_from(VECTORS["base"]).replace(on_decision=seen.append)
        principal = {"sub": "u-secreto", "tenant": "t-secreto"}
        never = FakeClient()
        decide(Context(config, never, Notices(), neutral_request(proof="none"), principal), Route("submit"))
        self.assertEqual([], never.calls)
        allow = FakeClient(ClientResult(True, {"proofStatus": "valid", "policyStatus": "e", "recommendedAction": "allow"}))
        decide(Context(config, allow, Notices(), neutral_request(), principal), Route("submit"))
        unknown = FakeClient(ClientResult(False, None, 403, "codigo-novo-do-servidor"))
        decide(Context(config, unknown, Notices(), neutral_request(), principal), Route("submit"))
        deny = FakeClient(ClientResult(True, {"proofStatus": "valid", "policyStatus": "e", "recommendedAction": "deny",
                                              "reasonCodes": ["u-secreto"]}))
        decide(Context(config, deny, Notices(), neutral_request(), principal), Route("submit"))
        self.assertEqual([
            {"operation": "submit", "outcome": "refused", "status": 401, "code": "proof-required"},
            {"operation": "submit", "outcome": "verified", "status": 200, "code": None},
            {"operation": "submit", "outcome": "refused", "status": 403, "code": "other"},
            {"operation": "submit", "outcome": "refused", "status": 403, "code": "other"},
        ], seen)
        self.assertNotIn("secreto", repr(seen))
        broken = config.replace(on_decision=lambda e: 1 / 0)
        decision = decide(Context(broken, never, Notices(), neutral_request(proof="none"), principal), Route("submit"))
        self.assertEqual((401, "proof-required"), (decision.status_code, decision.error["code"]))

    def test_replay_decision_carries_operation_id(self):
        client = FakeClient(ClientResult(True, {"proofStatus": "valid", "policyStatus": "e", "recommendedAction": "allow",
                                                "operationId": "op-1", "firstAdmission": True, "installationId": "i-1"}))
        decision = decide(Context(config_from(VECTORS["base"]), client, Notices(), neutral_request(), {"sub": "u", "tenant": "t"}),
                          Route("submit"))
        self.assertEqual(("op-1", True), (decision.operation_id, decision.first_admission))
        self.assertEqual("allow", decision.observation["action"])


class Configuration(unittest.TestCase):
    def test_config_vectors(self):
        self.assertGreaterEqual(len(VECTORS["config"]), 22)
        for v in VECTORS["config"]:
            with self.subTest(v["id"]):
                options = {**options_from(VECTORS["base"]), **options_from(v["input"]), "logger": RecordingLogger()}
                if v.get("ok"):
                    config = normalize_config(**options)
                    with self.assertRaises(dataclasses.FrozenInstanceError):
                        config.org = "x"  # congelada
                    continue
                with self.assertRaises(SentomaruConfigError) as caught:
                    normalize_config(**options)
                self.assertTrue(any(v["error"] in e for e in caught.exception.errors), f"{v['error']} não está em {caught.exception.errors}")

    def test_environment_variables_change_nothing_and_default_is_production(self):
        for name in ("APP_ENV", "ENVIRONMENT", "PYTHON_ENV", "DJANGO_SETTINGS_MODULE", "FLASK_DEBUG", "FLASK_ENV"):
            with mock.patch.dict(os.environ, {name: "development"}):
                with self.assertRaises(SentomaruConfigError):
                    normalize_config(**options_from(VECTORS["base"]), fail_open=True, logger=RecordingLogger())
                self.assertEqual("production", normalize_config(**options_from(VECTORS["base"]), logger=RecordingLogger()).environment)

    def test_acknowledged_kill_switch_in_production_logs_an_error(self):
        logger = RecordingLogger()
        normalize_config(**options_from(VECTORS["base"]), enabled=False, disabled_acknowledged=True, logger=logger)
        self.assertTrue(any(line.startswith("error:") and "DESABILITADO" in line for line in logger.lines))

    def test_all_errors_at_once_and_unknown_option(self):
        with self.assertRaises(SentomaruConfigError) as caught:
            normalize_config(environment="production", fail_open=True, allow_anonymous_context=True, failopen=True)
        self.assertGreaterEqual(len(caught.exception.errors), 5)
        self.assertTrue(any("opção desconhecida: 'failopen'" in e for e in caught.exception.errors))

    def test_the_workload_token_never_shows_in_repr(self):
        config = config_from(VECTORS["base"])
        self.assertNotIn(VECTORS["base"]["workloadToken"], repr(config))


class TargetUri(unittest.TestCase):
    def test_target_vectors(self):
        self.assertGreaterEqual(len(VECTORS["targets"]), 30)
        for v in VECTORS["targets"]:
            with self.subTest(v["id"]):
                config = config_from(VECTORS["base"], v.get("config"))
                raw = []
                if v["request"].get("host"):
                    raw.append(("Host", v["request"]["host"]))
                for name, value in (v["request"].get("headers") or {}).items():
                    for item in (value if isinstance(value, list) else [value]):
                        raw.append((name, item))
                request = Request("POST", v["request"]["url"], raw, v["request"].get("remoteAddress"), bool(v["request"].get("encrypted")))
                if v["expect"].get("error"):
                    with self.assertRaises(ForwardFormatError):
                        build_target_uri(request, config, v.get("routeOverride"))
                else:
                    self.assertEqual(v["expect"]["uri"], build_target_uri(request, config, v.get("routeOverride")))

    def test_token_binding_vectors(self):
        for v in VECTORS["tokenBinding"]:
            self.assertEqual(v["expect"], compute_token_binding(v["org"], v["app"], v["idpIssuer"], v["sub"], v["tokenIdentifier"]))


if __name__ == "__main__":
    unittest.main()
