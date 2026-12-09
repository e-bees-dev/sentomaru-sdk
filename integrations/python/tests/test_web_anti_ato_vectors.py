"""#635: auxiliares de Anti-ATO e dos cabeçalhos da borda (X-Sentomaru-Edge-*) com os mesmos casos neutros dos demais portes,
contracts/sdk/web-anti-ato-vectors-v1.json. Classes de falha: valor nulo ou de outro tipo enviado como false; checagem de credencial
vazada incompleta enviada como "não vazou"; cabeçalho da borda lido sem a chave ligada, sem o segredo certo ou de provedor não listado;
cabeçalho repetido aceito; ASN fora da lista do integrador enviado como "limpo"."""
import json
import unittest
from email.message import Message

from helpers import WEB_ANTI_ATO_VECTORS, read_json
from sentomaru_verifier import WebShieldClient, anti_ato_web_signals, edge_web_signals, leaked_credential_signal

VECTORS = read_json(WEB_ANTI_ATO_VECTORS)


def edge_options(options):
    return dict(
        trust_edge_headers=options.get("trustEdgeHeaders", False), shared_secret=options.get("sharedSecret"),
        trusted_providers=options.get("trustedProviders", []), datacenter_or_tor_asns=options.get("datacenterOrTorAsns", []),
    )


class WebAntiAtoVectorsTest(unittest.TestCase):
    def test_anti_ato_web_signals(self):
        for case in VECTORS["antiAtoWebSignals"]:
            with self.subTest(case["name"]):
                self.assertEqual(case["expected"], anti_ato_web_signals(case["input"]))

    def test_leaked_credential_signal(self):
        for case in VECTORS["leakedCredentialSignal"]:
            with self.subTest(case["name"]):
                self.assertEqual(case["expected"], leaked_credential_signal(case["input"]))

    def test_edge_web_signals_from_a_mapping(self):
        for case in VECTORS["edgeWebSignals"]:
            with self.subTest(case["name"]):
                self.assertEqual(case["expected"], edge_web_signals(case["headers"], **edge_options(case["options"])))

    def test_edge_web_signals_from_headers_with_get_all_and_mixed_case_names(self):
        for case in VECTORS["edgeWebSignals"]:
            message = Message()
            for name, values in case["headers"].items():
                for value in values:
                    message[name.title()] = value
            with self.subTest(case["name"]):
                self.assertEqual(case["expected"], edge_web_signals(message, **edge_options(case["options"])))

    def test_report_web_login_fraud_merges_the_filtered_members(self):
        for case in VECTORS["reportWebLoginFraud"]:
            captured: dict = {}

            def fake_open(req, timeout):
                captured.update(json.loads(req.data.decode("utf-8")))
                return 200, b'{"decision":"Allow","riskScore":0}'

            client = WebShieldClient("https://api.example.test", "ebees", "portal", "hml", "tok", opener=fake_open)
            data = case["input"]
            client.report_web_login_fraud("uid-1", "web_login", challenge_result=data.get("challengeResult"),
                                          anti_ato_signals=data.get("antiAtoSignals"))
            with self.subTest(case["name"]):
                self.assertEqual(case["expectedWebSignals"], captured.get("webSignals"))


if __name__ == "__main__":
    unittest.main()
