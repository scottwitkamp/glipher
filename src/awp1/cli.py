"""CLI entrypoint for AWP-1 (`awp1 verify`, `awp1 selftest`)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .core import VerifyError, unproject_lines, verify

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def cmd_verify(args: argparse.Namespace) -> int:
    provide = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    if "provide" in provide and isinstance(provide["provide"], dict):
        provide = provide["provide"]
    raw = sys.stdin.read() if args.frame == "-" else Path(args.frame).read_text(encoding="utf-8")

    t0 = time.perf_counter()
    try:
        res = verify(raw, provide, strip_fences=args.strip_fences)
    except VerifyError as ve:
        print(ve.compact(), file=sys.stderr)
        return 1
    us = (time.perf_counter() - t0) * 1e6

    if args.json:
        print(json.dumps({
            "ok": True,
            "format": res.source_format,
            "verify_us": round(us, 1),
            "max_tier": res.max_tier,
            "requires_hat": res.requires_hat,
            "badge": res.badge,
            "projection": res.projection_lines,
            "canonical_wire": res.canonical_wire,
        }, ensure_ascii=False, indent=2))
    else:
        print(f"PASS ({res.source_format}, {us:.0f} us, hat_required={res.requires_hat})")
        for line in res.projection_lines:
            print(line)
    return 0


def cmd_selftest(_: argparse.Namespace) -> int:
    provide = {
        "AUTH": {"scopes": ["db.read", "pay.write"], "vault_ids": ["vlt_pg", "vlt_stripe"]},
        "SQL": {"allow_templates": ["acct_bal"], "allow_scopes": ["db.read"]},
        "PAY": {"max_minor": 500000, "currencies": ["EUR"], "allow_beneficiaries": ["vnd_99"], "allow_scopes": ["pay.write"]},
        "WARN": {"min_severity": "LOW"},
    }
    wire = "\n".join([
        "NEED AUTH SQL PAY WARN",
        "AUTH A db.read vlt_pg",
        "SQL B A acct_bal 42",
        'IF B.bal < 250000 ERR FUNDS "low_bal"',
        "AUTH C pay.write vlt_stripe",
        "PAY D C 250000 EUR vnd_99 idem_881",
        'WARN HIGH D "payout_staged"',
        "RET D",
    ])
    t0 = time.perf_counter()
    res = verify(wire, provide)
    us = (time.perf_counter() - t0) * 1e6
    assert unproject_lines(res.projection_lines) == res.canonical_wire
    print(f"AWP-1 selftest PASS ({us:.0f} us, strict bijection verified):")
    for line in res.projection_lines:
        print(" ", line)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="awp1", description="AWP-1 deterministic 5-pass verifier & projector")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify an AWP-1 wire frame or compact JSON plan against a PROVIDE policy")
    p_ver.add_argument("frame", help="Path to wire/json file, or '-' to read stdin")
    p_ver.add_argument("--policy", required=True, help="Path to JSON Host.PROVIDE policy file")
    p_ver.add_argument("--strip-fences", action="store_true", help="Strip surrounding markdown code fences")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON result")
    p_ver.set_defaults(func=cmd_verify)

    p_st = sub.add_parser("selftest", help="Run built-in dual-scope verification & bijection self-test")
    p_st.set_defaults(func=cmd_selftest)

    ns = parser.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
