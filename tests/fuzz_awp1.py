"""Deterministic fuzz & property-based test suite for AWP-1 v0.1.0.

Tests:
  1. Thousands of randomly generated valid ASTs (wire + compact JSON):
     - Pass 5-pass verification with 0 unexpected errors
     - 100% strict bijection: unproject_lines(project_lines(ast)) == canonical_wire
     - Re-verification idempotency: verify(canonical_wire) == original VerifiedFrame
     - Exact wire <-> JSON AST & projection parity on paired frames
  2. Thousands of mutated invalid frames (wire + JSON + raw garbage):
     - 0 unexpected crashes (only VerifyError, or valid VerifiedFrame with bijection)
  3. Cross-runtime fuzz parity sample (Python core.py vs JS in site/index.html)
  4. Latency budget: mean verification time < 1.0 ms
"""

from __future__ import annotations

import argparse
import collections
import json
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from awp1 import (
    REGS,
    VerifyError,
    unproject_lines,
    verify,
    verify_json,
    verify_wire,
)
from awp1.core import CMP_OPS

REPO_ROOT = Path(__file__).resolve().parents[1]
SITE_HTML_PATH = REPO_ROOT / "site" / "index.html"

ERR_CODES = ("AUTH", "DENIED", "FUNDS", "LIMIT", "NOTFOUND", "TIMEOUT", "BAD")
SEVS = ("INFO", "LOW", "HIGH", "CRIT")
CMPS = tuple(sorted(CMP_OPS))
CCYS = ("EUR", "USD", "GBP", "JPY")
SCOPES = ("db.read", "db.write", "pay.write", "ops.admin")
VAULTS = ("vlt_pg", "vlt_stripe", "vlt_ops")
TEMPLATES = ("acct_bal", "find_user", "list_orders")
ENDPOINTS = ("ep_audit_sink", "ep_hook", "ep_notify")
BENEFICIARIES = ("vnd_99", "vnd_42", "acct_treasury")
FIELDS = ("bal", "status", "ok", "row", "score", "id", "x_1")

FUZZ_PROVIDE: dict[str, Any] = {
    "AUTH": {"scopes": list(SCOPES), "vault_ids": list(VAULTS)},
    "LOCK": {"max_ttl": 60},
    "GET": {},
    "SQL": {"allow_templates": list(TEMPLATES), "allow_scopes": ["db.read"]},
    "PUT": {"allow_scopes": ["db.write"]},
    "DEL": {"allow_scopes": ["ops.admin"]},
    "POST": {"allow_endpoints": list(ENDPOINTS), "allow_scopes": ["db.write", "ops.admin"]},
    "SEND": {},
    "PAY": {
        "max_minor": 500000,
        "currencies": list(CCYS),
        "allow_beneficiaries": list(BENEFICIARIES),
        "allow_scopes": ["pay.write"],
    },
    "RUN": {},
    "ASK": {},
    "WAIT": {"max_ms": 5000},
    "LOG": {},
    "WARN": {"min_severity": "INFO"},
}

SAFE_ASCII_CHARS = [chr(c) for c in range(32, 127) if chr(c) not in ('"', "\\")]


def _rand_ident(rng: random.Random, prefix: str = "id") -> str:
    extra = rng.choice(["", "_1", ".v2", ":a", "/b-3", "_x9"])
    return f"{prefix}_{rng.randint(1, 999)}{extra}"


def _rand_str(rng: random.Random) -> str:
    kind = rng.randrange(6)
    if kind == 0:
        return ""
    if kind == 1:
        return rng.choice([
            "hello world",
            "low_bal",
            "a | b -> c",
            "100ms 5s [STAGE]",
            "IF A == B RET NONE",
            "A B C D E F G H",
            "price: $100 (EUR)!",
        ])
    if kind == 2:
        return "".join(rng.choice(SAFE_ASCII_CHARS) for _ in range(128))
    length = rng.randint(1, 32)
    return "".join(rng.choice(SAFE_ASCII_CHARS) for _ in range(length))


def _rand_int_val(rng: random.Random) -> int:
    return rng.choice([
        0, 1, -1, 42, -99999, 250000,
        999999999999999, -999999999999999,
        rng.randint(-1000000, 1000000),
    ])


def _rand_operand(
    rng: random.Random,
    non_auth_regs: list[str],
    *,
    json_compatible: bool,
) -> tuple[str, Any]:
    choices = ["int", "str", "bool", "ccy"]
    if not json_compatible:
        choices.append("ident")
    if non_auth_regs:
        choices.extend(["reg", "reg_field"])
    pick = rng.choice(choices)
    if pick == "int":
        v = _rand_int_val(rng)
        return str(v), v
    if pick == "str":
        s = _rand_str(rng)
        # Keep JSON operand unambiguous vs reg_ref / WORD literals when paired
        if json_compatible and (
            s in ("TRUE", "FALSE")
            or s in REGS
            or (len(s) >= 3 and s[0] in REGS and s[1] == ".")
            or re.match(r"^-?[0-9]{1,15}$", s)
            or re.match(r"^[A-Z]{3}$", s)
        ):
            s = f"msg:{s}"
        return f'"{s}"', s
    if pick == "bool":
        b = rng.choice([True, False])
        return ("TRUE" if b else "FALSE"), b
    if pick == "ccy":
        c = rng.choice(CCYS)
        return c, c
    if pick == "ident":
        ident = _rand_ident(rng, "sym")
        return ident, ident
    if pick == "reg":
        r = rng.choice(non_auth_regs)
        return r, r
    r = rng.choice(non_auth_regs)
    f = rng.choice(FIELDS)
    rr = f"{r}.{f}"
    return rr, rr


def _rand_sql_scalar(rng: random.Random, *, json_compatible: bool) -> tuple[str, Any]:
    pick = rng.choice(["int", "str", "bool", "ident", "ccy"])
    if pick == "int":
        v = _rand_int_val(rng)
        return str(v), v
    if pick == "bool":
        b = rng.choice([True, False])
        return ("TRUE" if b else "FALSE"), b
    if pick == "ident":
        ident = _rand_ident(rng, "arg")
        return ident, ident
    if pick == "ccy":
        c = rng.choice(CCYS)
        return c, c
    s = _rand_str(rng)
    if json_compatible:
        # Ensure JSON _j_sql_scalar classifies as STR (not ident/int/ccy/bool)
        if not s or " " not in s:
            s = f"{s} !"
            if len(s) > 128:
                s = s[:126] + " !"
    return f'"{s}"', s


def generate_valid_frame(
    rng: random.Random,
    *,
    json_compatible: bool = True,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Generate a guaranteed-valid AWP-1 frame as (wire_str, json_dict, policy_dict)."""
    free_regs = list(REGS)
    rng.shuffle(free_regs)
    bound_regs: list[str] = []
    auth_by_scope: dict[str, list[str]] = collections.defaultdict(list)
    auth_regs: set[str] = set()
    used_caps: set[str] = set()

    wire_stmts: list[str] = []
    json_steps: list[dict[str, Any]] = []

    # 0..29 non-terminal statements + 1 terminal statement (total <= 31 statements => <= 32 lines)
    max_body = rng.randint(0, 20)
    if rng.random() < 0.08:
        max_body = rng.randint(21, 30)  # exercise near-MAX_LINES frames

    pure_mode = rng.random() < 0.08

    def non_auth_regs() -> list[str]:
        return [r for r in bound_regs if r not in auth_regs]

    def pick_reg_ref(allow_auth: bool) -> str:
        pool = bound_regs if allow_auth else non_auth_regs()
        r = rng.choice(pool)
        if rng.random() < 0.45:
            return f"{r}.{rng.choice(FIELDS)}"
        return r

    for _ in range(max_body):
        candidates: list[str] = []
        if free_regs:
            candidates.append("SET")
            if not pure_mode:
                candidates.extend(["AUTH", "LOCK", "GET", "SEND", "RUN"])
                if auth_by_scope["db.read"]:
                    candidates.append("SQL")
                if auth_by_scope["db.write"]:
                    candidates.append("PUT")
                if auth_by_scope["ops.admin"]:
                    candidates.append("DEL")
                if (auth_by_scope["db.write"] or auth_by_scope["ops.admin"]) and non_auth_regs():
                    candidates.append("POST")
                if auth_by_scope["pay.write"]:
                    candidates.append("PAY")
                if non_auth_regs():
                    candidates.append("ASK")

        # Void & IF statements don't consume a register
        candidates.append("IF")
        if not pure_mode:
            candidates.append("WAIT")
            if bound_regs:
                candidates.extend(["LOG", "WARN"])

        op = rng.choice(candidates)

        if op == "AUTH":
            dst = free_regs.pop()
            scope = rng.choice(SCOPES)
            vault = rng.choice(VAULTS)
            wire_stmts.append(f"AUTH {dst} {scope} {vault}")
            json_steps.append({"op": "AUTH", "dst": dst, "scope": scope, "vault": vault})
            bound_regs.append(dst)
            auth_regs.add(dst)
            auth_by_scope[scope].append(dst)
            used_caps.add("AUTH")
        elif op == "LOCK":
            dst = free_regs.pop()
            res_id = _rand_ident(rng, "res")
            ttl = rng.randint(1, 60)
            wire_stmts.append(f"LOCK {dst} {res_id} {ttl}")
            json_steps.append({"op": "LOCK", "dst": dst, "res": res_id, "ttl": ttl})
            bound_regs.append(dst)
            used_caps.add("LOCK")
        elif op == "GET":
            dst = free_regs.pop()
            key = _rand_ident(rng, "doc/k")
            wire_stmts.append(f"GET {dst} {key}")
            json_steps.append({"op": "GET", "dst": dst, "key": key})
            bound_regs.append(dst)
            used_caps.add("GET")
        elif op == "SQL":
            dst = free_regs.pop()
            auth = rng.choice(auth_by_scope["db.read"])
            tpl = rng.choice(TEMPLATES)
            nargs = rng.randint(0, 3)
            pairs = [_rand_sql_scalar(rng, json_compatible=json_compatible) for _ in range(nargs)]
            tail = (" " + " ".join(w for w, _ in pairs)) if pairs else ""
            wire_stmts.append(f"SQL {dst} {auth} {tpl}{tail}")
            json_steps.append({"op": "SQL", "dst": dst, "auth": auth, "tpl": tpl, "args": [j for _, j in pairs]})
            bound_regs.append(dst)
            used_caps.add("SQL")
        elif op == "SET":
            dst = free_regs.pop()
            w_val, j_val = _rand_operand(rng, non_auth_regs(), json_compatible=json_compatible)
            wire_stmts.append(f"SET {dst} {w_val}")
            json_steps.append({"op": "SET", "dst": dst, "val": j_val})
            bound_regs.append(dst)
        elif op == "PUT":
            dst = free_regs.pop()
            auth = rng.choice(auth_by_scope["db.write"])
            key = _rand_ident(rng, "kv/k")
            w_val, j_val = _rand_operand(rng, non_auth_regs(), json_compatible=json_compatible)
            wire_stmts.append(f"PUT {dst} {auth} {key} {w_val}")
            json_steps.append({"op": "PUT", "dst": dst, "auth": auth, "key": key, "val": j_val})
            bound_regs.append(dst)
            used_caps.add("PUT")
        elif op == "DEL":
            dst = free_regs.pop()
            auth = rng.choice(auth_by_scope["ops.admin"])
            target = _rand_ident(rng, "row")
            wire_stmts.append(f"DEL {dst} {auth} {target}")
            json_steps.append({"op": "DEL", "dst": dst, "auth": auth, "target": target})
            bound_regs.append(dst)
            used_caps.add("DEL")
        elif op == "POST":
            dst = free_regs.pop()
            auth = rng.choice(auth_by_scope["db.write"] + auth_by_scope["ops.admin"])
            ep = rng.choice(ENDPOINTS)
            body = pick_reg_ref(allow_auth=False)
            wire_stmts.append(f"POST {dst} {auth} {ep} {body}")
            json_steps.append({"op": "POST", "dst": dst, "auth": auth, "ep": ep, "body": body})
            bound_regs.append(dst)
            used_caps.add("POST")
        elif op == "SEND":
            dst = free_regs.pop()
            chan = _rand_ident(rng, "chan")
            rcpt = _rand_ident(rng, "rcpt")
            msg = _rand_str(rng)
            wire_stmts.append(f'SEND {dst} {chan} {rcpt} "{msg}"')
            json_steps.append({"op": "SEND", "dst": dst, "chan": chan, "rcpt": rcpt, "msg": msg})
            bound_regs.append(dst)
            used_caps.add("SEND")
        elif op == "PAY":
            dst = free_regs.pop()
            auth = rng.choice(auth_by_scope["pay.write"])
            amt = rng.randint(1, 500000)
            ccy = rng.choice(CCYS)
            to = rng.choice(BENEFICIARIES)
            idem = _rand_ident(rng, "idem")
            wire_stmts.append(f"PAY {dst} {auth} {amt} {ccy} {to} {idem}")
            json_steps.append({"op": "PAY", "dst": dst, "auth": auth, "amt": amt, "ccy": ccy, "to": to, "idem": idem})
            bound_regs.append(dst)
            used_caps.add("PAY")
        elif op == "RUN":
            dst = free_regs.pop()
            fn_id = _rand_ident(rng, "fn")
            nargs = rng.randint(0, 3)
            pairs = [_rand_operand(rng, non_auth_regs(), json_compatible=json_compatible) for _ in range(nargs)]
            tail = (" " + " ".join(w for w, _ in pairs)) if pairs else ""
            wire_stmts.append(f"RUN {dst} {fn_id}{tail}")
            json_steps.append({"op": "RUN", "dst": dst, "fn": fn_id, "args": [j for _, j in pairs]})
            bound_regs.append(dst)
            used_caps.add("RUN")
        elif op == "ASK":
            dst = free_regs.pop()
            ref = pick_reg_ref(allow_auth=False)
            prompt = _rand_str(rng)
            wire_stmts.append(f'ASK {dst} {ref} "{prompt}"')
            json_steps.append({"op": "ASK", "dst": dst, "ref": ref, "prompt": prompt})
            bound_regs.append(dst)
            used_caps.add("ASK")
        elif op == "WAIT":
            ms = rng.randint(1, 5000)
            wire_stmts.append(f"WAIT {ms}")
            json_steps.append({"op": "WAIT", "ms": ms})
            used_caps.add("WAIT")
        elif op in ("LOG", "WARN"):
            sev = rng.choice(SEVS)
            ref = pick_reg_ref(allow_auth=True)
            msg = _rand_str(rng)
            wire_stmts.append(f'{op} {sev} {ref} "{msg}"')
            json_steps.append({"op": op, "sev": sev, "ref": ref, "msg": msg})
            used_caps.add(op)
        elif op == "IF":
            w1, j1 = _rand_operand(rng, non_auth_regs(), json_compatible=json_compatible)
            cmp_op = rng.choice(CMPS)
            w2, j2 = _rand_operand(rng, non_auth_regs(), json_compatible=json_compatible)
            guard_choices = ["ERR", "RET"]
            if not pure_mode:
                guard_choices.append("WAIT")
                if bound_regs:
                    guard_choices.extend(["LOG", "WARN"])
            gop = rng.choice(guard_choices)
            if gop == "ERR":
                code = rng.choice(ERR_CODES)
                msg = _rand_str(rng)
                g_wire = f'ERR {code} "{msg}"'
                g_json: dict[str, Any] = {"op": "ERR", "code": code, "msg": msg}
            elif gop == "RET":
                if non_auth_regs() and rng.random() < 0.7:
                    ref = pick_reg_ref(allow_auth=False)
                    g_wire = f"RET {ref}"
                    g_json = {"op": "RET", "ref": ref}
                else:
                    g_wire = "RET NONE"
                    g_json = {"op": "RET", "ref": "NONE"}
            elif gop == "WAIT":
                ms = rng.randint(1, 5000)
                g_wire = f"WAIT {ms}"
                g_json = {"op": "WAIT", "ms": ms}
                used_caps.add("WAIT")
            else:
                sev = rng.choice(SEVS)
                ref = pick_reg_ref(allow_auth=True)
                msg = _rand_str(rng)
                g_wire = f'{gop} {sev} {ref} "{msg}"'
                g_json = {"op": gop, "sev": sev, "ref": ref, "msg": msg}
                used_caps.add(gop)
            wire_stmts.append(f"IF {w1} {cmp_op} {w2} {g_wire}")
            json_steps.append({"op": "IF", "lhs": j1, "cmp": cmp_op, "rhs": j2, "then": g_json})

    # Final terminator statement
    if rng.random() < 0.75:
        if non_auth_regs() and rng.random() < 0.75:
            ref = pick_reg_ref(allow_auth=False)
            wire_stmts.append(f"RET {ref}")
            json_steps.append({"op": "RET", "ref": ref})
        else:
            wire_stmts.append("RET NONE")
            json_steps.append({"op": "RET", "ref": "NONE"})
    else:
        code = rng.choice(ERR_CODES)
        msg = _rand_str(rng)
        wire_stmts.append(f'ERR {code} "{msg}"')
        json_steps.append({"op": "ERR", "code": code, "msg": msg})

    # Intentionally shuffle header capability order to test canonical ordering too
    cap_list = list(used_caps)
    rng.shuffle(cap_list)
    wire = "\n".join(["NEED " + (" ".join(cap_list) if cap_list else "NONE")] + wire_stmts)
    # Guard against rare >4096-byte generated frames (e.g. many 128-byte strings)
    while len(wire.encode("utf-8")) > 4096 and len(wire_stmts) > 1:
        # Regenerate a compact pure frame fallback
        return generate_valid_frame(rng, json_compatible=json_compatible)

    json_plan = {"needs": cap_list if cap_list else ["NONE"], "steps": json_steps}
    policy = {} if pure_mode else FUZZ_PROVIDE
    return wire, json_plan, policy


def mutate_wire(rng: random.Random, wire: str) -> str:
    lines = wire.splitlines()
    kind = rng.randrange(14)
    if kind == 0:
        # Corrupt header with implicit op, unknown cap, duplicate cap, or missing NEED
        mut = rng.choice([
            "NEED RET",
            "NEED AUTH SET",
            "NEED UNKNOWN_CAP",
            "NEED GET GET",
            "NEED",
            "AUTH A db.read vlt_pg",
            "NEED NONE GET",
        ])
        lines[0] = mut
    elif kind == 1:
        # Drop terminator or duplicate terminator (dead code)
        if rng.random() < 0.5 and len(lines) > 1:
            lines.pop()
        else:
            lines.append("RET NONE")
    elif kind == 2:
        # Inject illegal conditional bind
        lines.insert(1, "IF 1 == 1 GET A doc/k1")
    elif kind == 3:
        # Inject AuthHandle taint or unbound reg
        lines.insert(1, rng.choice([
            "AUTH A db.read vlt_pg\nRET A",
            "SET H G",
            "GET A k1\nGET A k2",
        ]))
    elif kind == 4:
        # Inject policy violations
        lines.insert(1, rng.choice([
            "PAY B A 999999 EUR vnd_99 idem_1",
            "PAY B A -5 EUR vnd_99 idem_1",
            "SQL B A evil_tpl 1",
            "LOCK A res_1 999",
            "WAIT 99999",
            "AUTH A bad.scope vlt_evil",
        ]))
    elif kind == 5:
        # Random token splice / arity break
        idx = rng.randrange(len(lines))
        parts = lines[idx].split(" ")
        if parts and rng.random() < 0.5:
            parts.pop(rng.randrange(len(parts)))
        else:
            parts.insert(rng.randrange(len(parts) + 1), rng.choice(["Z", "99999999999999999", '""', "$bad", "foo\\bar", "eur", "toString", "constructor", "__proto__"]))
        lines[idx] = " ".join(parts)
    elif kind == 6:
        # Whitespace / syntax violations
        idx = rng.randrange(len(lines))
        lines[idx] = rng.choice([
            " " + lines[idx],
            lines[idx] + " ",
            lines[idx].replace(" ", "  ", 1),
            lines[idx].replace(" ", "\t", 1),
            "",
        ])
    elif kind == 7:
        # Bad strings (unterminated, backslash, >128 bytes, non-ASCII)
        lines.insert(1, rng.choice([
            'ERR BAD "unterminated',
            'ERR BAD "bad\\escape"',
            f'ERR BAD "{"x" * 129}"',
            'ERR BAD "emoji 🚀 nope"',
            'ERR BAD "ctrl\x07bell"',
        ]))
    elif kind == 8:
        # Envelope overflow (>32 lines or >4096 bytes)
        if rng.random() < 0.5:
            lines.extend(["WAIT 1"] * 35)
        else:
            lines.extend([f'ERR BAD "{"a" * 120}"'] * 38)
    elif kind == 9:
        # Random slice/truncation of raw string
        if len(wire) > 2:
            cut = rng.randint(0, len(wire) - 1)
            return wire[:cut]
        return ""
    elif kind == 10:
        # Random character corruption (including unicode / control chars)
        if wire:
            pos = rng.randrange(len(wire))
            ch = rng.choice(["\x00", "\x0b", "\x0c", "\u2028", "\n", "\r", "\t", '"', "\\", "🟦", "é", " ", "$", "`"])
            return wire[:pos] + ch + wire[pos + 1:]
        return "\x00"
    elif kind == 11:
        # Swap two lines
        if len(lines) >= 2:
            i, j = rng.sample(range(len(lines)), 2)
            lines[i], lines[j] = lines[j], lines[i]
    elif kind == 12:
        # Wrap in markdown fences (unstripped)
        return f"```awp1\n{wire}\n```"
    else:
        # Pure random garbage
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 \n\t\"'\\{}[]:.,$@#🚀\x00\x7f"
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 220)))
    return "\n".join(lines)


def mutate_json(rng: random.Random, plan: dict[str, Any]) -> str:
    data = json.loads(json.dumps(plan))
    kind = rng.randrange(12)
    if kind == 0:
        return "{not valid json" + str(rng.randint(1, 99))
    if kind == 1:
        return json.dumps(rng.choice([None, [], 42, "str", {}, {"needs": "GET", "steps": []}]))
    if kind == 2:
        data["needs"] = rng.choice([["GET", "GET"], ["RET"], ["FLY"], [123], [None], ["NONE", "GET"]])
    elif kind == 3:
        data["steps"] = [] if rng.random() < 0.5 else (data["steps"] + [{"op": "WAIT", "ms": 1}] * 32)
    elif kind == 4 and data["steps"]:
        st = data["steps"][rng.randrange(len(data["steps"]))]
        if st:
            del st[rng.choice(list(st.keys()))]
    elif kind == 5 and data["steps"]:
        st = data["steps"][rng.randrange(len(data["steps"]))]
        k = rng.choice(list(st.keys()))
        st[k] = rng.choice([None, True, False, 1.5, 10**18, -10**18, [], {}, "bad\"quote", "bad\\slash", "émoji🚀", "x" * 130])
    elif kind == 6:
        data["steps"].insert(0, {"op": "UNKNOWN_OP", "dst": "A"})
    elif kind == 7:
        data["steps"].insert(0, {"op": "IF", "lhs": 1, "cmp": "==", "rhs": 1, "then": {"op": "SET", "dst": "A", "val": 1}})
    elif kind == 8:
        data["steps"].insert(0, {"op": "SQL", "dst": "A", "auth": "B", "tpl": "acct_bal", "args": "not_list"})
    elif kind == 9:
        data["steps"].insert(0, {"op": "RUN", "dst": "A", "fn": "f1", "args": {"bad": 1}})
    elif kind == 10:
        data["steps"].append({"op": "GET", "dst": "H", "key": "dead_after_ret"})
    else:
        data["steps"] = [rng.choice([None, 123, "step", []])]
    return json.dumps(data)


def _check_js_parity_sample(samples: list[tuple[str, dict[str, Any]]]) -> None:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js not found on PATH for JS fuzz parity check")

    html = SITE_HTML_PATH.read_text(encoding="utf-8")
    matches = re.findall(r"<script>([\s\S]*?)</script>", html)
    script_src = matches[-1]

    harness = r"""
const fs = require("fs");
const vm = require("vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const sandbox = { TextEncoder, performance: { now: () => 0 } };
sandbox.globalThis = sandbox;
vm.runInNewContext(payload.script, sandbox);
const api = sandbox.__AWP1__;

const out = payload.cases.map(([raw, policy]) => {
  try {
    const res = api.verify(raw, policy);
    return {
      ok: true,
      source_format: res.source_format,
      max_tier: res.max_tier,
      requires_hat: res.requires_hat,
      badge: res.badge,
      projection_lines: res.projection_lines,
      canonical_wire: res.canonical_wire,
      roundtrip_ok: api.unprojectLines(res.projection_lines) === res.canonical_wire,
    };
  } catch (err) {
    if (err instanceof api.VerifyError) {
      return { ok: false, line: err.line, code: err.code, detail: err.detail };
    }
    return { crash: String(err) };
  }
});
process.stdout.write(JSON.stringify(out));
"""
    proc = subprocess.run(
        [node, "-e", harness],
        input=json.dumps({"script": script_src, "cases": samples}),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node JS fuzz parity harness failed (rc={proc.returncode}):\n{proc.stderr}")
    js_results = json.loads(proc.stdout)

    for idx, ((raw, policy), js_res) in enumerate(zip(samples, js_results)):
        if "crash" in js_res:
            raise AssertionError(f"JS crashed on fuzz sample #{idx}: {js_res['crash']}\nINPUT:\n{raw!r}")
        try:
            res = verify(raw, policy)
            py_res = {
                "ok": True,
                "source_format": res.source_format,
                "max_tier": res.max_tier,
                "requires_hat": res.requires_hat,
                "badge": res.badge,
                "projection_lines": res.projection_lines,
                "canonical_wire": res.canonical_wire,
                "roundtrip_ok": unproject_lines(res.projection_lines) == res.canonical_wire,
            }
        except VerifyError as ve:
            py_res = {"ok": False, "line": ve.line, "code": ve.code, "detail": ve.detail}

        if py_res != js_res:
            raise AssertionError(
                f"Python != JS divergence on fuzz sample #{idx}:\n"
                f"INPUT:\n{raw!r}\nPYTHON: {py_res}\nJS:     {js_res}"
            )


def run_fuzz(valid_n: int, invalid_n: int, parity_n: int, seed: int) -> int:
    rng = random.Random(seed)
    valid_lat_ms: list[float] = []
    invalid_lat_ms: list[float] = []
    error_counts: collections.Counter[str] = collections.Counter()
    parity_samples: list[tuple[str, dict[str, Any]]] = []
    bijection_checked = 0
    json_parity_checked = 0
    mutated_valid_accidents = 0

    # 1. Valid AST fuzzing (wire + compact JSON + strict bijection)
    for i in range(valid_n):
        json_compat = (i % 4 != 0)  # 75% paired wire+JSON, 25% wire-only incl. bare ident operands
        wire, json_plan, policy = generate_valid_frame(rng, json_compatible=json_compat)

        t0 = time.perf_counter()
        res_w = verify_wire(wire, policy)
        valid_lat_ms.append((time.perf_counter() - t0) * 1000.0)

        # Strict 1:1 bijection check
        reconstructed = unproject_lines(res_w.projection_lines)
        if reconstructed != res_w.canonical_wire:
            raise AssertionError(
                f"Bijection mismatch on valid #{i} (seed={seed}):\n"
                f"CANONICAL:\n{res_w.canonical_wire}\nRECONSTRUCTED:\n{reconstructed}\n"
                f"PROJECTION:\n" + "\n".join(res_w.projection_lines)
            )
        # Re-verify canonical wire must yield identical output
        res_w2 = verify_wire(reconstructed, policy)
        if res_w2.canonical_wire != res_w.canonical_wire or res_w2.projection_lines != res_w.projection_lines:
            raise AssertionError(f"Idempotency mismatch on valid #{i}")
        bijection_checked += 1

        if json_compat:
            json_str = json.dumps(json_plan)
            t1 = time.perf_counter()
            res_j = verify_json(json_str, policy)
            valid_lat_ms.append((time.perf_counter() - t1) * 1000.0)
            if res_j.canonical_wire != res_w.canonical_wire or res_j.projection_lines != res_w.projection_lines:
                raise AssertionError(
                    f"Wire/JSON parity mismatch on valid #{i}:\n"
                    f"WIRE:\n{res_w.canonical_wire}\nJSON_WIRE:\n{res_j.canonical_wire}"
                )
            json_parity_checked += 1

        if len(parity_samples) < parity_n // 2:
            parity_samples.append((wire, policy))
            if json_compat and len(parity_samples) < parity_n // 2:
                parity_samples.append((json.dumps(json_plan), policy))

    # 2. Mutated invalid frames + random garbage (0 crashes allowed)
    for i in range(invalid_n):
        wire, json_plan, _ = generate_valid_frame(rng, json_compatible=True)
        bad_input = mutate_wire(rng, wire) if (i % 2 == 0) else mutate_json(rng, json_plan)
        t0 = time.perf_counter()
        try:
            res = verify(bad_input, FUZZ_PROVIDE)
            invalid_lat_ms.append((time.perf_counter() - t0) * 1000.0)
            # If mutation happened to produce another valid frame, bijection must still hold!
            mutated_valid_accidents += 1
            if unproject_lines(res.projection_lines) != res.canonical_wire:
                raise AssertionError(f"Bijection failed on accidentally valid mutated frame #{i}:\n{bad_input!r}")
        except VerifyError as ve:
            invalid_lat_ms.append((time.perf_counter() - t0) * 1000.0)
            error_counts[ve.code] += 1
        except Exception as exc:
            raise AssertionError(
                f"UNEXPECTED CRASH ({type(exc).__name__}: {exc}) on mutated frame #{i} (seed={seed}):\n{bad_input!r}"
            ) from exc

        if len(parity_samples) < parity_n:
            parity_samples.append((bad_input, FUZZ_PROVIDE))

    # 3. Cross-runtime Python vs JS fuzz parity
    _check_js_parity_sample(parity_samples)

    # 4. Latency summary & hard < 1.0 ms assertions
    all_lat = valid_lat_ms + invalid_lat_ms
    mean_valid = statistics.mean(valid_lat_ms)
    mean_invalid = statistics.mean(invalid_lat_ms)
    mean_all = statistics.mean(all_lat)
    p95_all = sorted(all_lat)[int(0.95 * len(all_lat))]
    max_all = max(all_lat)

    print(f"AWP-1 FUZZ PASS (seed={seed})")
    print(f"  Valid ASTs verified & bijected : {bijection_checked} (100.0% bijection)")
    print(f"  Paired Wire<->JSON verified    : {json_parity_checked} (100.0% parity)")
    print(f"  Mutated/random frames tested   : {invalid_n} (0 crashes, {len(error_counts)} distinct error codes, {mutated_valid_accidents} accidentally valid)")
    print(f"  Python<->JS fuzz parity sample : {len(parity_samples)} (100.0% identical)")
    print(f"  Latency (ms)                   : mean={mean_all:.4f} (valid={mean_valid:.4f}, invalid={mean_invalid:.4f}, p95={p95_all:.4f}, max={max_all:.4f})")
    top_errs = ", ".join(f"{k}:{v}" for k, v in error_counts.most_common(8))
    print(f"  Top error codes hit            : {top_errs}")

    if mean_all >= 1.0 or mean_valid >= 1.0 or mean_invalid >= 1.0:
        raise AssertionError(f"Latency budget exceeded 1.0 ms: mean_all={mean_all:.4f} ms")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AWP-1 bijection, crash, parity, and latency fuzz tests")
    parser.add_argument("--valid", type=int, default=2500, help="Number of valid random ASTs to generate")
    parser.add_argument("--invalid", type=int, default=5000, help="Number of mutated/random frames to fuzz")
    parser.add_argument("--parity", type=int, default=500, help="Number of fuzz frames cross-checked between Python and JS")
    parser.add_argument("--seed", type=int, default=20261231, help="Deterministic PRNG seed")
    args = parser.parse_args()
    return run_fuzz(args.valid, args.invalid, args.parity, args.seed)


if __name__ == "__main__":
    raise SystemExit(main())
