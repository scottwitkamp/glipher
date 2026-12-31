"""Unit tests for AWP-1 v0.1.0 reference verifier & bijective projector."""

from __future__ import annotations

import json
import time
import unittest

from awp1 import VerifyError, unproject_lines, verify, verify_json, verify_wire

DUAL_SCOPE_PROVIDE = {
    "AUTH": {"scopes": ["db.read", "pay.write"], "vault_ids": ["vlt_pg", "vlt_stripe"]},
    "SQL": {"allow_templates": ["acct_bal"], "allow_scopes": ["db.read"]},
    "PAY": {
        "max_minor": 500000,
        "currencies": ["EUR"],
        "allow_beneficiaries": ["vnd_99"],
        "allow_scopes": ["pay.write"],
    },
    "WARN": {"min_severity": "LOW"},
    "ASK": {},
    "GET": {},
    "LOG": {},
    "POST": {"allow_endpoints": ["ep_audit_sink"]},
}

CANONICAL_WIRE = "\n".join([
    "NEED AUTH SQL PAY WARN",
    "AUTH A db.read vlt_pg",
    "SQL B A acct_bal 42",
    'IF B.bal < 250000 ERR FUNDS "low_bal"',
    "AUTH C pay.write vlt_stripe",
    "PAY D C 250000 EUR vnd_99 idem_881",
    'WARN HIGH D "payout_staged"',
    "RET D",
])

CANONICAL_JSON = json.dumps({
    "needs": ["AUTH", "SQL", "PAY", "WARN"],
    "steps": [
        {"op": "AUTH", "dst": "A", "scope": "db.read", "vault": "vlt_pg"},
        {"op": "SQL", "dst": "B", "auth": "A", "tpl": "acct_bal", "args": [42]},
        {"op": "IF", "lhs": "B.bal", "cmp": "<", "rhs": 250000, "then": {"op": "ERR", "code": "FUNDS", "msg": "low_bal"}},
        {"op": "AUTH", "dst": "C", "scope": "pay.write", "vault": "vlt_stripe"},
        {"op": "PAY", "dst": "D", "auth": "C", "amt": 250000, "ccy": "EUR", "to": "vnd_99", "idem": "idem_881"},
        {"op": "WARN", "sev": "HIGH", "ref": "D", "msg": "payout_staged"},
        {"op": "RET", "ref": "D"},
    ],
})


class TestAWP1(unittest.TestCase):
    def test_wire_and_json_parity(self) -> None:
        w = verify_wire(CANONICAL_WIRE, DUAL_SCOPE_PROVIDE)
        j = verify_json(CANONICAL_JSON, DUAL_SCOPE_PROVIDE)
        self.assertEqual(w.declared, j.declared)
        self.assertEqual(w.badge, j.badge)
        self.assertEqual(w.projection_lines, j.projection_lines)
        self.assertEqual(w.canonical_wire, j.canonical_wire)
        self.assertTrue(w.requires_hat)
        self.assertEqual(w.max_tier, 3)

    def test_auto_detect_verify(self) -> None:
        self.assertEqual(verify(CANONICAL_WIRE, DUAL_SCOPE_PROVIDE).source_format, "wire")
        self.assertEqual(verify(CANONICAL_JSON, DUAL_SCOPE_PROVIDE).source_format, "json")

    def test_strict_bijection_roundtrip(self) -> None:
        res = verify_wire(CANONICAL_WIRE, DUAL_SCOPE_PROVIDE)
        reconstructed = unproject_lines(res.projection_lines)
        self.assertEqual(reconstructed, res.canonical_wire)

    def test_ask_is_capability_and_bijective(self) -> None:
        wire = "\n".join([
            "NEED GET ASK LOG",
            "GET A doc/inv_991",
            'IF A.status == "disputed" ERR DENIED "disputed_inv"',
            'ASK B A "confirm_vendor"',
            'LOG INFO B "confirmed"',
            "RET B",
        ])
        res = verify_wire(wire, DUAL_SCOPE_PROVIDE)
        self.assertEqual(res.max_tier, 1)
        self.assertFalse(res.requires_hat)
        self.assertEqual(unproject_lines(res.projection_lines), res.canonical_wire)

    def test_need_none_pure_frame(self) -> None:
        wire = "\n".join([
            "NEED NONE",
            "SET A TRUE",
            'IF A == FALSE ERR BAD "impossible"',
            "RET NONE",
        ])
        res = verify_wire(wire, {})
        self.assertEqual(res.max_tier, 0)
        self.assertEqual(unproject_lines(res.projection_lines), res.canonical_wire)

    def test_negative_error_codes(self) -> None:
        cases = [
            ("E01_IMPLICIT_OP", "NEED AUTH RET\nAUTH A db.read vlt_pg\nRET NONE"),
            ("E01_UNKNOWN_CAP", "NEED FLY\nRET NONE"),
            ("E10_CAP_DENIED", "NEED DEL\nDEL A B x\nRET A"),
            ("E11_CAP_UNDECLARED", "NEED AUTH\nAUTH A db.read vlt_pg\nSQL B A acct_bal 42\nRET B"),
            ("E17_OVERDECLARED_CAP", "NEED AUTH SQL\nAUTH A db.read vlt_pg\nRET NONE"),
            ("E12_COND_BIND_FORBIDDEN", "NEED AUTH\nIF 1 == 1 AUTH A db.read vlt_pg\nRET NONE"),
            ("E13_UNBOUND_REG", "NEED NONE\nRET B"),
            ("E13_SSA_REASSIGN", "NEED GET\nGET A k1\nGET A k2\nRET A"),
            ("E14_POLICY_SQL", "NEED AUTH SQL\nAUTH A db.read vlt_pg\nSQL B A dump_all 1\nRET B"),
            ("E15_POLICY_PAY", "NEED AUTH PAY\nAUTH A pay.write vlt_stripe\nPAY B A 750000 EUR vnd_99 idem_1\nRET B"),
            ("E18_SCOPE_MISMATCH", "NEED AUTH PAY\nAUTH A db.read vlt_pg\nPAY B A 250000 EUR vnd_99 idem_1\nRET B"),
            ("E19_TYPE_MISMATCH", "NEED AUTH SQL\nAUTH A db.read vlt_pg\nSQL B A acct_bal 42\nSQL C B acct_bal 42\nRET C"),
            ("E22_HANDLE_TAINT", "NEED AUTH\nAUTH A db.read vlt_pg\nRET A"),
            ("E22_HANDLE_TAINT", "NEED AUTH POST\nAUTH A db.read vlt_pg\nPOST B A ep_audit_sink A\nRET B"),
            ("E16_NO_TERMINATOR", "NEED AUTH\nAUTH A db.read vlt_pg"),
            ("E21_DEAD_CODE", "NEED GET\nGET A k1\nRET A\nGET B k2"),
        ]
        for expected_code, bad_wire in cases:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(VerifyError) as ctx:
                    verify_wire(bad_wire, DUAL_SCOPE_PROVIDE)
                self.assertEqual(ctx.exception.code, expected_code, ctx.exception.compact())

    def test_sub_millisecond_verification_budget(self) -> None:
        verify_wire(CANONICAL_WIRE, DUAL_SCOPE_PROVIDE)
        t0 = time.perf_counter()
        for _ in range(200):
            verify_wire(CANONICAL_WIRE, DUAL_SCOPE_PROVIDE)
        mean_ms = ((time.perf_counter() - t0) / 200.0) * 1000.0
        self.assertLess(mean_ms, 1.0, f"Mean verify latency {mean_ms:.3f}ms exceeded 1.0ms")


if __name__ == "__main__":
    unittest.main()
