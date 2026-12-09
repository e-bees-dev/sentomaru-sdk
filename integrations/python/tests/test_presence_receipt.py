"""Recibo de presença web: conferência offline (Plano 46 / W-B02).

Vetores do contrato, os mesmos que o .NET, o Node, o Java, o Go e o PHP leem: contracts/web/web-presence-receipt-vectors-v1.json (recibos
assinados pelo servidor e cópias alteradas, com a chave publicada e outra chave). A verificação da assinatura precisa do extra ``receipt``;
sem ele os casos de assinatura são pulados, salvo com SENTOMARU_REQUIRE_RECEIPT_EXTRA=1 (o passo do CI que instala o lock), que os torna
obrigatórios.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import unittest

from sentomaru_verifier import (ReceiptDependencyMissing, canonical_base64url, presence_receipt_matches, presence_receipt_message,
                                verify_presence_receipt)

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "contracts" / "web" / "web-presence-receipt-vectors-v1.json").read_text("utf-8"))

try:
    import cryptography  # noqa: F401
    HAVE_EXTRA = True
except ImportError:
    HAVE_EXTRA = False
REQUIRE_EXTRA = os.environ.get("SENTOMARU_REQUIRE_RECEIPT_EXTRA") == "1"


def _valid() -> dict:
    return next(c["receipt"] for c in VECTORS["cases"] if c["name"] == "valid")


class PresenceReceiptFormatTests(unittest.TestCase):
    def test_message_has_twelve_lines_and_refuses_out_of_format(self):
        valid = _valid()
        self.assertEqual(12, len(presence_receipt_message(valid).decode("utf-8").split("\n")))
        self.assertIsNone(presence_receipt_message(None))
        for change in [{"verifiedAt": "4102444800"}, {"verifiedAt": True}, {"verifiedAt": -1}, {"verifiedAt": 2**53}, {"userVerified": 1},
                       {"operation": valid["operation"] + "\n"}, {"scope": valid["scope"] + "\n"}, {"keyId": valid["keyId"] + "\n"}]:
            self.assertIsNone(presence_receipt_message({**valid, **change}), change)

    def test_matches_compares_the_five_members_exactly(self):
        valid = _valid()
        want = {"scope": valid["scope"], "subject_ref": valid["subjectRef"], "operation": valid["operation"],
                "operation_id": valid["operationId"], "payload_digest": valid["payloadDigest"]}
        self.assertTrue(presence_receipt_matches(valid, **want))
        for member in want:
            self.assertFalse(presence_receipt_matches(valid, **{**want, member: want[member] + "x"}), member)

    def test_canonical_base64url(self):
        nonce = _valid()["nonce"]
        self.assertTrue(canonical_base64url(nonce, 16))
        self.assertFalse(canonical_base64url(nonce[:21] + "N", 16))
        self.assertFalse(canonical_base64url(nonce, 15))
        self.assertFalse(canonical_base64url(nonce + "\n", 16))

    @unittest.skipIf(HAVE_EXTRA, "the extra is installed")
    def test_without_the_extra_verify_says_what_to_install(self):
        self.assertFalse(REQUIRE_EXTRA, "SENTOMARU_REQUIRE_RECEIPT_EXTRA=1 but cryptography does not import")
        with self.assertRaises(ReceiptDependencyMissing):
            verify_presence_receipt(_valid(), VECTORS["keys"]["published"])


@unittest.skipUnless(HAVE_EXTRA or REQUIRE_EXTRA, "optional extra 'receipt' (cryptography) not installed")
class PresenceReceiptSignatureTests(unittest.TestCase):
    def test_every_shared_vector_with_the_pem_and_with_a_key_id_lookup(self):
        self.assertEqual(19, len(VECTORS["cases"]))
        keys = VECTORS["keys"]
        for case in VECTORS["cases"]:
            self.assertEqual(case["verifies"], verify_presence_receipt(case["receipt"], keys[case["key"]]), case["name"])
            # The published key is trusted only under its own keyId; "other" stands for a key the receipt does not name.
            if case["key"] == "published":
                lookup = lambda key_id: keys["published"] if key_id == VECTORS["keyId"] else None  # noqa: E731
            else:
                lookup = lambda key_id: keys["other"]  # noqa: E731
            self.assertEqual(case["verifies"], verify_presence_receipt(case["receipt"], lookup), case["name"] + " (lookup)")

    def test_bad_key_input_is_false_never_an_exception(self):
        def boom(_):
            raise RuntimeError("boom")

        for key in [None, "", "not a pem", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", boom, lambda _: None, 42]:
            self.assertFalse(verify_presence_receipt(_valid(), key), repr(key))
        self.assertFalse(verify_presence_receipt(None, VECTORS["keys"]["published"]))


if __name__ == "__main__":
    unittest.main()
