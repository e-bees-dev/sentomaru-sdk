"""Plano 46 / W-B17: o guardrail de LLM/MCP com os mesmos casos neutros do .NET e do Node (contracts/sdk/llm-guardrail-vectors-v1.json; a
saída esperada vem do motor .NET, então divergir aqui falha este teste). Classes de falha: formato de CPF/CNPJ não redigido ou dígito
verificador mal classificado; injeção em português não sinalizada; argumento aninhado, número JSON ou nome de propriedade pulado; JSON
fundo ou grande demais percorrido sem limite; ordem de achados diferente do .NET; ferramenta MCP fora da lista aceita."""
import json
import unittest

from helpers import LLM_GUARDRAIL_VECTORS, read_json
from sentomaru_verifier import (MAX_JSON_DEPTH, MAX_JSON_STRINGS, LlmGuardrailResult, evaluate_mcp_tool_call, inspect_llm_json,
                                inspect_llm_text, looks_like_prompt_injection)

VECTORS = read_json(LLM_GUARDRAIL_VECTORS)


class LlmGuardrailVectorsTest(unittest.TestCase):
    def assert_json_result(self, actual: LlmGuardrailResult, expected: dict) -> None:
        self.assertEqual(expected["allowed"], actual.allowed)
        self.assertEqual(expected["promptInjectionSuspected"], actual.prompt_injection_suspected)
        self.assertEqual(expected["findings"], actual.findings)
        if expected["redacted"] is None:
            self.assertEqual("", actual.redacted_text)
        else:
            self.assertEqual(expected["redacted"], json.loads(actual.redacted_text))

    def test_limits_are_the_dotnet_ones(self):
        self.assertEqual({"maxJsonDepth": MAX_JSON_DEPTH, "maxJsonStrings": MAX_JSON_STRINGS}, VECTORS["limits"])

    def test_inspect_text(self):
        self.assertGreaterEqual(len(VECTORS["inspect"]), 40)
        for case in VECTORS["inspect"]:
            with self.subTest(case["name"]):
                result = inspect_llm_text(case["input"], case["enforce"])
                expected = case["expected"]
                self.assertEqual(expected, {"allowed": result.allowed, "promptInjectionSuspected": result.prompt_injection_suspected,
                                            "findings": result.findings, "redactedText": result.redacted_text})
                self.assertEqual(expected["promptInjectionSuspected"], looks_like_prompt_injection(case["input"]))

    def test_inspect_json(self):
        for case in VECTORS["inspectJson"]:
            with self.subTest(case["name"]):
                self.assert_json_result(inspect_llm_json(case["input"], case["enforce"]), case["expected"])

    def test_mcp_tool_call(self):
        for case in VECTORS["mcpToolCall"]:
            with self.subTest(case["name"]):
                self.assert_json_result(evaluate_mcp_tool_call(case["tool"], case["arguments"], case["allowedTools"], case["enforce"]),
                                        case["expected"])

    def test_numbers_keep_every_digit_and_a_parsed_value_gives_the_same_result(self):
        raw = inspect_llm_json('{"small":12345678901234567,"pan":4111111111111111}')
        self.assertEqual('{"small":12345678901234567,"pan":"[REDACTED:PAN]"}', raw.redacted_text)
        case = next(c for c in VECTORS["inspectJson"] if c["name"] == "nested strings, numbers and property names")
        self.assert_json_result(inspect_llm_json(json.loads(case["input"]), case["enforce"]), case["expected"])
        self.assert_json_result(inspect_llm_json(case["input"].encode(), case["enforce"]), case["expected"])

    def test_more_strings_than_the_limit_is_refused_and_the_limit_itself_passes(self):
        many = lambda n: json.dumps(["a"] * n)  # noqa: E731
        self.assertEqual(LlmGuardrailResult(False, False, ["json_too_large"], ""), inspect_llm_json(many(MAX_JSON_STRINGS + 1)))
        self.assertTrue(inspect_llm_json(many(MAX_JSON_STRINGS)).allowed)

    def test_text_that_is_not_json_raises_instead_of_passing(self):
        for bad in ["", "{", '{"a":1,}', "[1 2]", "NaN", "{'a':1}", '{"a":"\x01"}', "[" * 5000 + "]" * 5000]:
            with self.subTest(bad[:20]):
                with self.assertRaises(ValueError):
                    inspect_llm_json(bad)

    def test_an_mcp_call_without_arguments_is_an_empty_object(self):
        self.assertEqual(LlmGuardrailResult(True, False, [], "{}"), evaluate_mcp_tool_call("t", None, ["t"]))


if __name__ == "__main__":
    unittest.main()
