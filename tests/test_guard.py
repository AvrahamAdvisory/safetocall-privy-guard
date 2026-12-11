# SPDX-License-Identifier: MIT
"""Offline tests: no network, no secrets. Run from the repo folder:
    python -m unittest discover -s tests -v
"""
import json
import os
import sys
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from eth_abi import encode as abi_encode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import guard  # noqa: E402
from guard import (GuardPolicy, SafeToCallAnswer, _sel, addresses_to_check,  # noqa: E402
                   decision_record, review_and_cosign)

WALLET_URL = "https://api.privy.io/v1/wallets/testwallet0/rpc"
TOKEN = "0x4200000000000000000000000000000000000006"
FLAGGED = "0x2222222222222222222222222222222222222222"
OTHER = "0x1111111111111111111111111111111111111111"
NC = ["business logic (this is not an audit)"]


def request(to=TOKEN, data="0x", expiry_s=300):
    return {"method": "POST", "url": WALLET_URL,
            "body": {"method": "eth_signTransaction", "params": {"transaction": {
                "to": to, "value": "0x0", "data": data, "chain_id": 8453, "type": 2, "nonce": 0,
                "gas_limit": 100000, "max_fee_per_gas": 100000000, "max_priority_fee_per_gas": 1000000}}},
            "headers": {"privy-app-id": "test-app",
                        "privy-request-expiry": str(int(time.time() * 1000) + expiry_s * 1000)}}


def calldata(sig, types, values):
    return "0x" + _sel(sig) + abi_encode(types, values).hex()


def checker_from(answers):
    """answers: {lower address: answer}; returns a SafeToCallAnswer with .raw
    set, like the real MCP client does."""
    def _check(chain_id, address, policy):
        a = answers[address.lower()]
        raw = json.dumps(a, separators=(",", ":"))
        ans = SafeToCallAnswer(json.loads(raw))
        ans.raw = raw
        return ans, 5, 1
    return _check


class CalldataDecoding(unittest.TestCase):
    def test_plain_call_checks_to_only(self):
        targets, note = addresses_to_check({"to": TOKEN, "data": "0xd0e30db0"})
        self.assertEqual(targets, [("to", TOKEN)])
        self.assertIn("not an approval call", note)

    def test_approve_spender(self):
        data = calldata("approve(address,uint256)", ["address", "uint256"], [FLAGGED, 5])
        targets, _ = addresses_to_check({"to": TOKEN, "data": data})
        self.assertEqual([(r, a.lower()) for r, a in targets], [("to", TOKEN), ("spender", FLAGGED)])

    def test_permit2_batch_tokens_and_spender(self):
        data = calldata("permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)",
                        ["address", "((address,uint160,uint48,uint48)[],address,uint256)", "bytes"],
                        [OTHER, ([(TOKEN, 5, 2 ** 40, 0), (OTHER, 5, 2 ** 40, 0)], FLAGGED, 2 ** 40),
                         b"\x00" * 65])
        targets, _ = addresses_to_check({"to": OTHER, "data": data})
        self.assertEqual([r for r, _ in targets], ["to", "token", "token", "spender"])
        self.assertEqual(targets[-1][1].lower(), FLAGGED)

    def test_truncated_approve_raises(self):
        with self.assertRaises(ValueError):
            addresses_to_check({"to": TOKEN, "data": "0x095ea7b3" + "00" * 10})


class DecisionRecord(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def test_signed_caution_keeps_raw_answer(self):
        caution = {"verdict": "caution", "reason": "test reason", "not_checked": NC,
                   "signature": {"alg": "test", "value": "abc"}}
        d = review_and_cosign(request(), self.key, GuardPolicy(sign_on_caution=True),
                              checker=checker_from({TOKEN: caution}))
        self.assertTrue(d.sign)
        rec = decision_record(d)
        line = json.dumps(rec)                       # must be JSON-serialisable
        back = json.loads(line)
        self.assertEqual(back["verdict"], "caution")
        self.assertEqual(len(back["answers"]), 1)
        entry = back["answers"][0]
        self.assertEqual(set(entry), {"chain_id", "address", "answer", "checked_at"})
        self.assertEqual(entry["chain_id"], 8453)
        self.assertEqual(entry["answer"], json.dumps(caution, separators=(",", ":")))  # exact text
        self.assertEqual(json.loads(entry["answer"])["signature"], {"alg": "test", "value": "abc"})
        self.assertEqual(len(back["request_sha256"]), 64)
        self.assertEqual(len(back["signature_sha256"]), 64)
        self.assertNotIn(d.signature, line)          # the usable signature is not logged

    def test_stop_spender_refused_and_both_answers_recorded(self):
        data = calldata("approve(address,uint256)", ["address", "uint256"], [FLAGGED, 5])
        answers = {TOKEN: {"verdict": "no_flags_found", "not_checked": NC},
                   FLAGGED: {"verdict": "stop", "reason": "test", "not_checked": NC}}
        d = review_and_cosign(request(data=data), self.key, GuardPolicy(),
                              checker=checker_from(answers))
        self.assertFalse(d.sign)
        self.assertIsNone(d.signature)
        rec = decision_record(d)
        self.assertEqual([a["address"].lower() for a in rec["answers"]], [TOKEN, FLAGGED])
        self.assertIsNone(rec["signature_sha256"])

    def test_answer_without_verdict_is_recorded_and_refused(self):
        limited = {"error": "too many checks", "no_check_run": "No check was run."}
        d = review_and_cosign(request(), self.key, GuardPolicy(), checker=checker_from({TOKEN: limited}))
        self.assertFalse(d.sign)
        self.assertIn("fail closed", d.reason)
        self.assertEqual(json.loads(decision_record(d)["answers"][0]["answer"]), limited)

    def test_plain_dict_checker_still_works(self):
        def plain(chain_id, address, policy):
            return {"verdict": "no_flags_found", "not_checked": NC}, 1, 1
        d = review_and_cosign(request(), self.key, GuardPolicy(), checker=plain)
        self.assertTrue(d.sign)
        self.assertEqual(json.loads(d.answers[0]["answer"])["verdict"], "no_flags_found")

    def test_long_expiry_refused_before_any_check(self):
        def never(*a):
            raise AssertionError("SafeToCall must not be called")
        d = review_and_cosign(request(expiry_s=3600), self.key, GuardPolicy(), checker=never)
        self.assertFalse(d.sign)
        self.assertEqual(decision_record(d)["answers"], [])

    def test_mcp_client_keeps_raw_text(self):
        raw = '{"verdict": "caution",  "not_checked": ["x"], "sig": "z"}'   # odd spacing on purpose

        class Resp:
            headers = {"content-type": "application/json"}
            text = json.dumps({"jsonrpc": "2.0", "id": 1,
                               "result": {"content": [{"type": "text", "text": raw}]}})

            def raise_for_status(self):
                pass
        real = guard.requests.post
        guard.requests.post = lambda *a, **k: Resp()
        try:
            ans = guard._mcp_call("https://example.invalid/mcp", 8453, TOKEN, 1.0)
        finally:
            guard.requests.post = real
        self.assertEqual(ans["verdict"], "caution")
        self.assertEqual(ans.raw, raw)


if __name__ == "__main__":
    unittest.main()
