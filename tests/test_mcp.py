#!/usr/bin/env python3
"""Planchet Box tests: Ed25519 (RFC 8032 vector), core box logic,
and the stdio protocol. Standard library only. Run:
python3 -m unittest discover -s tests -v  (from the repo root)."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import planchet_box as bx  # noqa: E402

SEED = bytes(range(1, 33))
SEED2 = bytes(range(101, 133))
PK = bx.ed25519_publickey(SEED)
PK_B64 = base64.b64encode(PK).decode("ascii")
PLANCHET = {
    "type": "JV_PASSPORT_PAYLOAD",
    "spec_version": "1.0.0",
    "claim": "One free citation check, on the house.",
    "preset": "coupon_offer",
}
FUTURE = "2027-06-01T00:00:00Z"


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 20, 20, 0, 0,
                          tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += timedelta(seconds=seconds)


def make_box(clock=None):
    return bx.PlanchetBox(bx.MemoryStore(), clock=clock)


def stock(box, **over):
    args = {
        "box_id": "box-1", "host_id": "host:corner-perch",
        "contract_ref": "carriage:2026-0001",
        "planchet": dict(PLANCHET), "quantity_cap": 3,
        "tariff_chits": 10, "expires_at": FUTURE,
    }
    args.update(over)
    return box.stock_box(args)


def dispense_and_sign(box, seed=SEED, recipient="agent:visitor-1"):
    box.register_key({"recipient_id": recipient,
                      "public_key": base64.b64encode(
                          bx.ed25519_publickey(seed)).decode()})
    out = box.request_dispense({"box_id": "box-1",
                                "recipient_id": recipient})
    msg = bx.receipt_message("box-1", out["planchet_hash"],
                             out["nonce"])
    sig = base64.b64encode(bx.ed25519_sign(seed, msg)).decode()
    return out, sig


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc4"
            "4449c5697b326919703bac031cae7f60")
        pk = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a"
            "0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873"
            "e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0"
            "595bbe24655141438e7a100b")
        self.assertEqual(bx.ed25519_publickey(seed), pk)
        self.assertEqual(bx.ed25519_sign(seed, b""), sig)
        self.assertTrue(bx.ed25519_verify(pk, b"", sig))
        self.assertFalse(bx.ed25519_verify(pk, b"x", sig))

    def test_sign_verify_roundtrip_and_tamper(self):
        msg = b"planchet-box-receipt/v1\nbox\nabc\ndef"
        sig = bx.ed25519_sign(SEED, msg)
        self.assertTrue(bx.ed25519_verify(PK, msg, sig))
        bad = bytearray(sig)
        bad[10] ^= 1
        self.assertFalse(bx.ed25519_verify(PK, msg, bytes(bad)))
        self.assertFalse(bx.ed25519_verify(PK, msg, sig[:63]))
        self.assertFalse(bx.ed25519_verify(PK, msg, b""))


class StockTests(unittest.TestCase):
    def test_stock_computes_hash_and_share_terms(self):
        box = make_box()
        out = stock(box)
        self.assertTrue(out["stocked"])
        self.assertEqual(out["planchet_hash"],
                         bx.planchet_hash_of(PLANCHET))
        self.assertEqual(out["host_share_percent"], 10)

    def test_stock_refuses_hash_mismatch(self):
        box = make_box()
        with self.assertRaises(bx.BoxError) as ctx:
            stock(box, planchet_hash="0" * 64)
        self.assertEqual(ctx.exception.code, "hash_mismatch")

    def test_stock_refuses_dead_or_double_stock(self):
        box = make_box()
        with self.assertRaises(bx.BoxError):
            stock(box, expires_at="2020-01-01T00:00:00Z")
        stock(box)
        with self.assertRaises(bx.BoxError) as ctx:
            stock(box)
        self.assertEqual(ctx.exception.code, "box_exists")


class DistributionTests(unittest.TestCase):
    def test_valid_receipt_counts_and_accrues_a_tenth(self):
        box = make_box()
        stock(box)
        out, sig = dispense_and_sign(box)
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out["dispense_id"],
                                  "signature": sig})
        self.assertEqual(res["recorded"], "distribution")
        self.assertEqual(res["tariff_chits"], 10)
        self.assertEqual(res["host_share_chits"], 1.0)  # a tenth
        status = box.get_box_status({"box_id": "box-1"})
        self.assertEqual(status["distributions"], 1)
        self.assertEqual(status["attempts"], 0)
        self.assertEqual(status["stock_remaining"], 2)
        stmt = box.get_host_statement({"box_id": "box-1"})
        self.assertEqual(stmt["distributions"], 1)
        self.assertEqual(stmt["gross_chits"], 10.0)
        self.assertEqual(stmt["host_share_chits"], 1.0)
        self.assertEqual(stmt["host_share_tenths"], 10)

    def test_no_valid_receipt_records_attempt_only(self):
        box = make_box()
        stock(box)
        out, _ = dispense_and_sign(box)
        bad = base64.b64encode(b"\x00" * 64).decode()
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out["dispense_id"],
                                  "signature": bad})
        self.assertEqual(res["recorded"], "attempt")
        self.assertFalse(res["distribution"])
        status = box.get_box_status({"box_id": "box-1"})
        self.assertEqual(status["distributions"], 0)
        self.assertEqual(status["attempts"], 1)
        self.assertEqual(status["stock_remaining"], 3)
        stmt = box.get_host_statement({"box_id": "box-1"})
        self.assertEqual(stmt["gross_chits"], 0.0)
        self.assertEqual(stmt["host_share_chits"], 0.0)
        self.assertEqual(stmt["attempts_not_billed"], 1)

    def test_missing_signature_and_wrong_key_are_attempts(self):
        box = make_box()
        stock(box)
        out, _ = dispense_and_sign(box)
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out["dispense_id"]})
        self.assertEqual(res["recorded"], "attempt")
        out2 = box.request_dispense({"box_id": "box-1",
                                     "recipient_id":
                                         "agent:visitor-1"})
        # signed by a different key than the key of record
        msg2 = bx.receipt_message("box-1", out2["planchet_hash"],
                                  out2["nonce"])
        sig2 = base64.b64encode(bx.ed25519_sign(SEED2,
                                                msg2)).decode()
        res2 = box.submit_receipt(
            {"box_id": "box-1", "dispense_id": out2["dispense_id"],
             "signature": sig2})
        self.assertEqual(res2["recorded"], "attempt")
        self.assertEqual(res2["reason"],
                         "invalid_or_missing_signature")

    def test_nonce_cannot_be_spent_twice(self):
        box = make_box()
        stock(box)
        out, sig = dispense_and_sign(box)
        box.submit_receipt({"box_id": "box-1",
                            "dispense_id": out["dispense_id"],
                            "signature": sig})
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out["dispense_id"],
                                  "signature": sig})
        self.assertEqual(res["recorded"], "attempt")
        self.assertEqual(res["reason"], "nonce_already_spent")
        status = box.get_box_status({"box_id": "box-1"})
        self.assertEqual(status["distributions"], 1)

    def test_stale_nonce_is_an_attempt(self):
        clock = Clock()
        box = make_box(clock)
        stock(box)
        out, sig = dispense_and_sign(box)
        clock.advance(bx.NONCE_TTL_SECONDS + 1)
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out["dispense_id"],
                                  "signature": sig})
        self.assertEqual(res["recorded"], "attempt")
        self.assertEqual(res["reason"], "stale_nonce")

    def test_unregistered_recipient_refused(self):
        box = make_box()
        stock(box)
        with self.assertRaises(bx.BoxError) as ctx:
            box.request_dispense({"box_id": "box-1",
                                  "recipient_id": "agent:nobody"})
        self.assertEqual(ctx.exception.code,
                         "unregistered_recipient")


class DeathTests(unittest.TestCase):
    def test_exhausted_stock_refuses_to_dispense(self):
        box = make_box()
        stock(box, quantity_cap=1)
        out, sig = dispense_and_sign(box)
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out["dispense_id"],
                                  "signature": sig})
        self.assertEqual(res["recorded"], "distribution")
        status = box.get_box_status({"box_id": "box-1"})
        self.assertEqual(status["state"], "exhausted")
        self.assertEqual(status["stock_remaining"], 0)
        with self.assertRaises(bx.BoxError) as ctx:
            box.request_dispense({"box_id": "box-1",
                                  "recipient_id": "agent:visitor-1"})
        self.assertEqual(ctx.exception.code, "stock_exhausted")

    def test_second_outstanding_nonce_dies_at_completion(self):
        box = make_box()
        stock(box, quantity_cap=1)
        out1, sig1 = dispense_and_sign(box)
        out2, sig2 = dispense_and_sign(box)
        box.submit_receipt({"box_id": "box-1",
                            "dispense_id": out1["dispense_id"],
                            "signature": sig1})
        res = box.submit_receipt({"box_id": "box-1",
                                  "dispense_id": out2["dispense_id"],
                                  "signature": sig2})
        self.assertEqual(res["recorded"], "attempt")
        self.assertEqual(res["reason"], "exhausted_at_completion")

    def test_expired_stock_refuses_to_dispense(self):
        clock = Clock()
        box = make_box(clock)
        stock(box, expires_at="2026-12-21T00:00:00Z")
        box.register_key({"recipient_id": "agent:visitor-1",
                          "public_key": PK_B64})
        clock.advance(2 * 24 * 3600)
        with self.assertRaises(bx.BoxError) as ctx:
            box.request_dispense({"box_id": "box-1",
                                  "recipient_id": "agent:visitor-1"})
        self.assertEqual(ctx.exception.code, "stock_expired")
        status = box.get_box_status({"box_id": "box-1"})
        self.assertEqual(status["state"], "expired")


class LedgerTests(unittest.TestCase):
    def test_chain_is_hash_linked_and_counts_derive(self):
        box = make_box()
        stock(box)
        for _ in range(2):
            out, sig = dispense_and_sign(box)
            box.submit_receipt({"box_id": "box-1",
                                "dispense_id": out["dispense_id"],
                                "signature": sig})
        chain = box._chain("box-1")
        self.assertEqual(len(chain), 2)
        self.assertEqual(chain[0]["prev_hash"], "GENESIS")
        self.assertEqual(chain[1]["prev_hash"], chain[0]["hash"])
        for rec in chain:
            body = {k: v for k, v in rec.items() if k != "hash"}
            self.assertEqual(
                rec["hash"],
                hashlib.sha256(json.dumps(
                    body, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest())
        stmt = box.get_host_statement({"box_id": "box-1"})
        self.assertEqual(stmt["gross_chits"], 20.0)
        self.assertEqual(stmt["host_share_chits"], 2.0)


class StdioTests(unittest.TestCase):
    def test_stdio_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            store = os.path.join(td, "store.json")
            env = dict(os.environ, PLANCHET_BOX_STORE=store)
            proc = subprocess.Popen(
                [sys.executable,
                 os.path.join(ROOT, "planchet_box_mcp.py")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                text=True, env=env)

            def call(obj):
                proc.stdin.write(json.dumps(obj) + "\n")
                proc.stdin.flush()
                return json.loads(proc.stdout.readline())

            r = call({"jsonrpc": "2.0", "id": 1,
                      "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18"}})
            self.assertEqual(r["result"]["serverInfo"]["name"],
                             "planchet-box")
            r = call({"jsonrpc": "2.0", "id": 2,
                      "method": "tools/list"})
            names = [t["name"] for t in r["result"]["tools"]]
            self.assertEqual(len(names), 6)
            r = call({"jsonrpc": "2.0", "id": 3,
                      "method": "tools/call",
                      "params": {"name": "stock_box",
                                 "arguments": {
                                     "box_id": "stdio-box",
                                     "host_id": "host:x",
                                     "contract_ref": "c:1",
                                     "planchet": dict(PLANCHET),
                                     "quantity_cap": 2,
                                     "tariff_chits": 10,
                                     "expires_at": FUTURE}}})
            self.assertFalse(r["result"]["isError"])
            r = call({"jsonrpc": "2.0", "id": 4,
                      "method": "tools/call",
                      "params": {"name": "get_box_status",
                                 "arguments": {"box_id": "stdio-box"}}})
            self.assertEqual(
                r["result"]["structuredContent"]["stock_remaining"],
                2)
            proc.stdin.close()
            proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
