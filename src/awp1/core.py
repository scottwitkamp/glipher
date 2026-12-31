"""
AWP-1 v1.0.1 Reference Implementation (Zero-Dependency Python)

Provides:
  - Strict LL(1) AWP-1 wire lexer & parser (SPEC v1.0.1)
  - Equivalent compact JSON plan parser compiling into the exact same AST
  - Unified 5-pass deterministic static verifier:
      Pass 1: Exact capability set equality (NEED == Used <= PROVIDE)
      Pass 2: SSA totality & no-bind-in-IF guard check
      Pass 3: Static typecheck, AuthHandle scope check, & E22_HANDLE_TAINT
      Pass 4: Static policy refinement bounds (SQL templates, PAY caps, TTLs, etc.)
      Pass 5: Terminator presence & dead-code rejection
  - Deterministic 1:1 bijective ideographic projection (zero LLM inference)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

MAX_BYTES = 4096
MAX_LINES = 32
MAX_STR_BYTES = 128

OPCODES: tuple[str, ...] = (
    "NEED", "AUTH", "LOCK", "GET", "SQL", "SET", "PUT", "DEL", "POST",
    "SEND", "PAY", "RUN", "IF", "ASK", "WAIT", "LOG", "WARN", "ERR", "RET",
)
CAP_TOKENS: frozenset[str] = frozenset({
    "AUTH", "LOCK", "GET", "SQL", "PUT", "DEL",
    "POST", "SEND", "PAY", "RUN", "ASK", "WAIT", "LOG", "WARN",
})
IMPLICIT_OPS: frozenset[str] = frozenset({"SET", "IF", "ERR", "RET"})
REGS: tuple[str, ...] = ("A", "B", "C", "D", "E", "F", "G", "H")
REG_SET: frozenset[str] = frozenset(REGS)
CMP_OPS: frozenset[str] = frozenset({"==", "!=", "<", "<=", ">", ">="})
SEV_TOKENS: dict[str, int] = {"INFO": 0, "LOW": 1, "HIGH": 2, "CRIT": 3}
ERR_TOKENS: frozenset[str] = frozenset({
    "AUTH", "DENIED", "FUNDS", "LIMIT", "NOTFOUND", "TIMEOUT", "BAD",
})
BIND_OPS: frozenset[str] = frozenset({
    "AUTH", "LOCK", "GET", "SQL", "SET", "PUT", "DEL", "POST",
    "SEND", "PAY", "RUN", "ASK",
})
VOID_OPS: frozenset[str] = frozenset({"WAIT", "LOG", "WARN"})
TERM_OPS: frozenset[str] = frozenset({"RET", "ERR"})

RE_FIELD = re.compile(r"^[a-z_][a-zA-Z0-9_]{0,31}$")
RE_IDENT = re.compile(r"^[a-z_][a-zA-Z0-9_.:/\-]{0,63}$")
RE_CCY = re.compile(r"^[A-Z]{3}$")
RE_INT = re.compile(r"^-?[0-9]{1,15}$")

GLYPHS: dict[str, str] = {
    "NEED": "🛡️", "AUTH": "🔑", "LOCK": "🔒", "GET": "📥", "SQL": "🗄️",
    "SET": "📦", "PUT": "✏️", "DEL": "🗑️", "POST": "🌐", "SEND": "📤",
    "PAY": "💸", "RUN": "⚙️", "IF": "🤔", "ASK": "🙋", "WAIT": "⏳",
    "LOG": "📋", "WARN": "🚨", "ERR": "💥", "RET": "🏁",
}
REG_GLYPHS: dict[str, str] = {
    "A": "🟦", "B": "🟧", "C": "🟩", "D": "🟪",
    "E": "🟨", "F": "🟫", "G": "⬜", "H": "⬛",
}
GLYPH_TO_OP: dict[str, str] = {v: k for k, v in GLYPHS.items()}
GLYPH_TO_REG: dict[str, str] = {v: k for k, v in REG_GLYPHS.items()}

TIERS: dict[str, int] = {
    "NEED": 0, "SET": 0, "IF": 0, "ERR": 0, "RET": 0,
    "AUTH": 1, "LOCK": 1, "GET": 1, "SQL": 1, "ASK": 1, "WAIT": 1, "LOG": 1, "WARN": 1,
    "PUT": 2, "POST": 2, "RUN": 2,
    "DEL": 3, "SEND": 3, "PAY": 3,
}
TIER_BADGES: dict[int, str] = {
    0: "🟢T0",
    1: "🔵T1",
    2: "🟠T2",
    3: "🔴T3-STAGE",
}


@dataclass
class VerifyError(Exception):
    """Deterministic static-verification or parse error."""
    line: int
    code: str
    detail: str

    def compact(self) -> str:
        return f"ERR_VERIFY L{self.line} {self.code} {self.detail}"

    def __str__(self) -> str:
        return self.compact()


@dataclass
class Stmt:
    """Normalized AST node shared by AWP-1 wire and compact JSON inputs."""
    line: int
    op: str
    args: dict[str, Any] = field(default_factory=dict)
    cap: Optional[str] = None


@dataclass
class VerifiedFrame:
    """Result of a successful parse + 5-pass verification."""
    source_format: str
    declared: set[str]
    stmts: list[Stmt]
    max_tier: int
    requires_hat: bool
    badge: str
    projection_lines: list[str]
    canonical_wire: str


def strip_markdown_fences(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip()
    return text


def lex_line(line: str, line_no: int) -> list[tuple[str, str]]:
    if not line or line[0] == " " or line[-1] == " ":
        raise VerifyError(line_no, "E01_SYNTAX", "leading_or_trailing_space")
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            j = i + 1
            buf = []
            while j < n and line[j] != '"':
                c = line[j]
                if c == "\\" or not (32 <= ord(c) <= 126):
                    raise VerifyError(line_no, "E02_BAD_STR", "invalid_char")
                buf.append(c)
                j += 1
            if j >= n or line[j] != '"':
                raise VerifyError(line_no, "E02_BAD_STR", "unterminated")
            s = "".join(buf)
            if len(s.encode("ascii")) > MAX_STR_BYTES:
                raise VerifyError(line_no, "E02_BAD_STR", "len>128")
            tokens.append(("STR", s))
            i = j + 1
        else:
            j = i
            while j < n and line[j] != " ":
                if not (33 <= ord(line[j]) <= 126):
                    raise VerifyError(line_no, "E01_SYNTAX", "non_ascii")
                j += 1
            tokens.append(("WORD", line[i:j]))
            i = j
        if i < n:
            if line[i] != " ":
                raise VerifyError(line_no, "E01_SYNTAX", "expected_space")
            i += 1
            if i < n and line[i] == " ":
                raise VerifyError(line_no, "E01_SYNTAX", "double_space")
    return tokens


def parse_reg_ref_str(word: str) -> Optional[tuple[str, Optional[str]]]:
    if word in REG_SET:
        return (word, None)
    if len(word) >= 3 and word[0] in REG_SET and word[1] == "." and RE_FIELD.match(word[2:]):
        return (word[0], word[2:])
    return None


def _is_reg_ref(tok: tuple[str, str]) -> Optional[tuple[str, Optional[str]]]:
    return parse_reg_ref_str(tok[1]) if tok[0] == "WORD" else None


def _is_scalar(tok: tuple[str, str]) -> bool:
    kind, val = tok
    if kind == "STR":
        return True
    return bool(RE_INT.match(val) or RE_IDENT.match(val) or RE_CCY.match(val) or val in ("TRUE", "FALSE"))


def _parse_operand(tok: tuple[str, str], line_no: int) -> dict[str, Any]:
    rr = _is_reg_ref(tok)
    if rr:
        return {"kind": "reg_ref", "reg": rr[0], "field": rr[1], "raw": tok[1]}
    if _is_scalar(tok):
        return {"kind": "scalar", "type": tok[0], "val": tok[1]}
    raise VerifyError(line_no, "E03_BAD_OPERAND", tok[1][:24])


def _expect_word(tokens: list[tuple[str, str]], idx: int, line_no: int) -> str:
    if idx >= len(tokens) or tokens[idx][0] != "WORD":
        raise VerifyError(line_no, "E01_SYNTAX", f"expected_word@{idx}")
    return tokens[idx][1]


def _expect_str(tokens: list[tuple[str, str]], idx: int, line_no: int) -> str:
    if idx >= len(tokens) or tokens[idx][0] != "STR":
        raise VerifyError(line_no, "E01_SYNTAX", f"expected_str@{idx}")
    return tokens[idx][1]


def _expect_reg(tokens: list[tuple[str, str]], idx: int, line_no: int) -> str:
    w = _expect_word(tokens, idx, line_no)
    if w not in REG_SET:
        raise VerifyError(line_no, "E04_BAD_REG", w[:16])
    return w


def _expect_ident(tokens: list[tuple[str, str]], idx: int, line_no: int) -> str:
    w = _expect_word(tokens, idx, line_no)
    if not RE_IDENT.match(w):
        raise VerifyError(line_no, "E05_BAD_IDENT", w[:24])
    return w


def _expect_int(tokens: list[tuple[str, str]], idx: int, line_no: int) -> int:
    w = _expect_word(tokens, idx, line_no)
    if not RE_INT.match(w):
        raise VerifyError(line_no, "E06_BAD_INT", w[:24])
    return int(w)


def _parse_guard_stmt(tokens: list[tuple[str, str]], line_no: int) -> Stmt:
    if not tokens or tokens[0][0] != "WORD":
        raise VerifyError(line_no, "E01_SYNTAX", "missing_guard")
    op = tokens[0][1]
    if op in BIND_OPS:
        raise VerifyError(line_no, "E12_COND_BIND_FORBIDDEN", op)
    if op not in (TERM_OPS | VOID_OPS):
        raise VerifyError(line_no, "E07_BAD_OP", op[:16])
    return _parse_stmt_tokens(tokens, line_no)


def _parse_stmt_tokens(tokens: list[tuple[str, str]], line_no: int) -> Stmt:
    op = _expect_word(tokens, 0, line_no)
    n = len(tokens)

    if op == "AUTH":
        if n != 4: raise VerifyError(line_no, "E01_ARITY", "AUTH")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "scope": _expect_ident(tokens, 2, line_no), "vault_id": _expect_ident(tokens, 3, line_no)}, "AUTH")
    if op == "LOCK":
        if n != 4: raise VerifyError(line_no, "E01_ARITY", "LOCK")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "res_id": _expect_ident(tokens, 2, line_no), "ttl_s": _expect_int(tokens, 3, line_no)}, "LOCK")
    if op == "GET":
        if n != 3: raise VerifyError(line_no, "E01_ARITY", "GET")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "key_uri": _expect_ident(tokens, 2, line_no)}, "GET")
    if op == "SQL":
        if n < 4: raise VerifyError(line_no, "E01_ARITY", "SQL")
        args = []
        for t in tokens[4:]:
            if not _is_scalar(t):
                raise VerifyError(line_no, "E03_BAD_SCALAR", t[1][:24])
            args.append({"type": t[0], "val": t[1]})
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "auth": _expect_reg(tokens, 2, line_no), "tpl_id": _expect_ident(tokens, 3, line_no), "sql_args": args}, "SQL")
    if op == "SET":
        if n != 3: raise VerifyError(line_no, "E01_ARITY", "SET")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "operand": _parse_operand(tokens[2], line_no)}, None)
    if op == "PUT":
        if n != 5: raise VerifyError(line_no, "E01_ARITY", "PUT")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "auth": _expect_reg(tokens, 2, line_no), "key": _expect_ident(tokens, 3, line_no), "val": _parse_operand(tokens[4], line_no)}, "PUT")
    if op == "DEL":
        if n != 4: raise VerifyError(line_no, "E01_ARITY", "DEL")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "auth": _expect_reg(tokens, 2, line_no), "target": _expect_ident(tokens, 3, line_no)}, "DEL")
    if op == "POST":
        if n != 5: raise VerifyError(line_no, "E01_ARITY", "POST")
        rr = _is_reg_ref(tokens[4])
        if not rr: raise VerifyError(line_no, "E04_BAD_REG", tokens[4][1][:16])
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "auth": _expect_reg(tokens, 2, line_no), "ep_id": _expect_ident(tokens, 3, line_no), "payload_ref": rr}, "POST")
    if op == "SEND":
        if n != 5: raise VerifyError(line_no, "E01_ARITY", "SEND")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "chan": _expect_ident(tokens, 2, line_no), "rcpt": _expect_ident(tokens, 3, line_no), "msg": _expect_str(tokens, 4, line_no)}, "SEND")
    if op == "PAY":
        if n != 7: raise VerifyError(line_no, "E01_ARITY", "PAY")
        ccy = _expect_word(tokens, 4, line_no)
        if not RE_CCY.match(ccy): raise VerifyError(line_no, "E06_BAD_CCY", ccy[:16])
        return Stmt(line_no, op, {
            "dst": _expect_reg(tokens, 1, line_no), "auth": _expect_reg(tokens, 2, line_no),
            "amt": _expect_int(tokens, 3, line_no), "ccy": ccy,
            "to": _expect_ident(tokens, 5, line_no), "idem": _expect_ident(tokens, 6, line_no),
        }, "PAY")
    if op == "RUN":
        if n < 3: raise VerifyError(line_no, "E01_ARITY", "RUN")
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "fn_id": _expect_ident(tokens, 2, line_no), "run_args": [_parse_operand(t, line_no) for t in tokens[3:]]}, "RUN")
    if op == "ASK":
        if n != 4: raise VerifyError(line_no, "E01_ARITY", "ASK")
        rr = _is_reg_ref(tokens[2])
        if not rr: raise VerifyError(line_no, "E04_BAD_REG", tokens[2][1][:16])
        return Stmt(line_no, op, {"dst": _expect_reg(tokens, 1, line_no), "ref": rr, "prompt": _expect_str(tokens, 3, line_no)}, "ASK")
    if op == "WAIT":
        if n != 2: raise VerifyError(line_no, "E01_ARITY", "WAIT")
        return Stmt(line_no, op, {"ms": _expect_int(tokens, 1, line_no)}, "WAIT")
    if op in ("LOG", "WARN"):
        if n != 4: raise VerifyError(line_no, "E01_ARITY", op)
        sev = _expect_word(tokens, 1, line_no)
        if sev not in SEV_TOKENS: raise VerifyError(line_no, "E06_BAD_SEV", sev[:16])
        rr = _is_reg_ref(tokens[2])
        if not rr: raise VerifyError(line_no, "E04_BAD_REG", tokens[2][1][:16])
        return Stmt(line_no, op, {"sev": sev, "ref": rr, "msg": _expect_str(tokens, 3, line_no)}, op)
    if op == "ERR":
        if n != 3: raise VerifyError(line_no, "E01_ARITY", "ERR")
        code = _expect_word(tokens, 1, line_no)
        if code not in ERR_TOKENS: raise VerifyError(line_no, "E06_BAD_ERR", code[:16])
        return Stmt(line_no, op, {"code": code, "msg": _expect_str(tokens, 2, line_no)}, None)
    if op == "RET":
        if n != 2: raise VerifyError(line_no, "E01_ARITY", "RET")
        if tokens[1] == ("WORD", "NONE"):
            return Stmt(line_no, op, {"ref": None}, None)
        rr = _is_reg_ref(tokens[1])
        if not rr: raise VerifyError(line_no, "E04_BAD_REG", tokens[1][1][:16])
        return Stmt(line_no, op, {"ref": rr}, None)
    if op == "IF":
        if n < 5: raise VerifyError(line_no, "E01_ARITY", "IF")
        op1 = _parse_operand(tokens[1], line_no)
        cmp_op = _expect_word(tokens, 2, line_no)
        if cmp_op not in CMP_OPS: raise VerifyError(line_no, "E06_BAD_CMP", cmp_op[:16])
        op2 = _parse_operand(tokens[3], line_no)
        guard = _parse_guard_stmt(tokens[4:], line_no)
        return Stmt(line_no, "IF", {"op1": op1, "cmp": cmp_op, "op2": op2, "guard": guard}, guard.cap)

    raise VerifyError(line_no, "E07_BAD_OP", op[:16])


def parse_wire(wire: str) -> tuple[set[str], list[Stmt]]:
    if len(wire.encode("utf-8")) > MAX_BYTES:
        raise VerifyError(0, "E00_ENVELOPE", "bytes>4096")
    norm = wire.replace("\r\n", "\n")
    if not norm:
        lines: list[str] = []
    else:
        if norm.endswith("\n"):
            norm = norm[:-1]
        lines = norm.split("\n")
    if not lines or len(lines) > MAX_LINES:
        raise VerifyError(0, "E00_ENVELOPE", f"lines={len(lines)}")

    hdr_toks = lex_line(lines[0], 1)
    if _expect_word(hdr_toks, 0, 1) != "NEED" or len(hdr_toks) < 2:
        raise VerifyError(1, "E01_HEADER", "missing_NEED")

    declared: set[str] = set()
    if not (len(hdr_toks) == 2 and hdr_toks[1] == ("WORD", "NONE")):
        for t in hdr_toks[1:]:
            if t[0] != "WORD":
                raise VerifyError(1, "E01_UNKNOWN_CAP", t[1][:16])
            w = t[1]
            if w in IMPLICIT_OPS:
                raise VerifyError(1, "E01_IMPLICIT_OP", f"remove_{w}_from_NEED_keep_in_body")
            if w not in CAP_TOKENS:
                raise VerifyError(1, "E01_UNKNOWN_CAP", w[:16])
            if w in declared:
                raise VerifyError(1, "E01_HEADER", f"dup_cap:{w}")
            declared.add(w)

    stmts = [_parse_stmt_tokens(lex_line(line, idx), idx) for idx, line in enumerate(lines[1:], start=2)]
    if not stmts:
        raise VerifyError(1, "E16_NO_TERMINATOR", "empty_body")
    return declared, stmts


def _validate_str_val(v: Any, line_no: int, label: str) -> str:
    if not isinstance(v, str) or len(v.encode("utf-8")) > MAX_STR_BYTES:
        raise VerifyError(line_no, "E02_BAD_STR", f"field:{label}")
    for ch in v:
        if ch in ('"', "\\") or not (32 <= ord(ch) <= 126):
            raise VerifyError(line_no, "E02_BAD_STR", f"invalid_char:{label}")
    return v


def _j_str(obj: dict[str, Any], key: str, line_no: int) -> str:
    return _validate_str_val(obj.get(key), line_no, key)


def _j_reg(obj: dict[str, Any], key: str, line_no: int) -> str:
    v = obj.get(key)
    if not isinstance(v, str) or v not in REG_SET:
        raise VerifyError(line_no, "E04_BAD_REG", f"{key}={str(v)[:16]}")
    return v


def _j_reg_ref(obj: dict[str, Any], key: str, line_no: int) -> tuple[str, Optional[str]]:
    v = obj.get(key)
    if not isinstance(v, str):
        raise VerifyError(line_no, "E04_BAD_REG", f"{key}=non_str")
    rr = parse_reg_ref_str(v)
    if not rr:
        raise VerifyError(line_no, "E04_BAD_REG", f"{key}={v[:16]}")
    return rr


def _j_ident(obj: dict[str, Any], key: str, line_no: int) -> str:
    v = obj.get(key)
    if not isinstance(v, str) or not RE_IDENT.match(v):
        raise VerifyError(line_no, "E05_BAD_IDENT", f"{key}={str(v)[:20]}")
    return v


def _j_int(obj: dict[str, Any], key: str, line_no: int) -> int:
    v = obj.get(key)
    if isinstance(v, bool) or not isinstance(v, int) or not RE_INT.match(str(v)):
        raise VerifyError(line_no, "E06_BAD_INT", f"{key}={str(v)[:16]}")
    return v


def _j_operand(v: Any, line_no: int) -> dict[str, Any]:
    if isinstance(v, bool):
        return {"kind": "scalar", "type": "WORD", "val": "TRUE" if v else "FALSE"}
    if isinstance(v, int):
        s = str(v)
        if not RE_INT.match(s):
            raise VerifyError(line_no, "E03_BAD_OPERAND", s[:20])
        return {"kind": "scalar", "type": "WORD", "val": s}
    if isinstance(v, str):
        rr = parse_reg_ref_str(v)
        if rr:
            return {"kind": "reg_ref", "reg": rr[0], "field": rr[1], "raw": v}
        if v in ("TRUE", "FALSE") or RE_INT.match(v) or RE_CCY.match(v):
            return {"kind": "scalar", "type": "WORD", "val": v}
        _validate_str_val(v, line_no, "operand")
        return {"kind": "scalar", "type": "STR", "val": v}
    raise VerifyError(line_no, "E03_BAD_OPERAND", str(v)[:20])


def _j_sql_scalar(v: Any, line_no: int) -> dict[str, str]:
    if isinstance(v, bool):
        return {"type": "WORD", "val": "TRUE" if v else "FALSE"}
    if isinstance(v, int):
        s = str(v)
        if not RE_INT.match(s):
            raise VerifyError(line_no, "E03_BAD_SCALAR", s[:20])
        return {"type": "WORD", "val": s}
    if isinstance(v, str):
        if RE_INT.match(v) or RE_IDENT.match(v) or RE_CCY.match(v) or v in ("TRUE", "FALSE"):
            return {"type": "WORD", "val": v}
        _validate_str_val(v, line_no, "scalar")
        return {"type": "STR", "val": v}
    raise VerifyError(line_no, "E03_BAD_SCALAR", str(v)[:20])


def _parse_json_step(st: dict[str, Any], line_no: int, in_guard: bool = False) -> Stmt:
    if not isinstance(st, dict) or not isinstance(st.get("op"), str):
        raise VerifyError(line_no, "E01_SYNTAX", "missing_op")
    op = st["op"]
    if in_guard:
        if op in BIND_OPS:
            raise VerifyError(line_no, "E12_COND_BIND_FORBIDDEN", op)
        if op not in (TERM_OPS | VOID_OPS):
            raise VerifyError(line_no, "E07_BAD_OP", op[:16])

    if op == "AUTH":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "scope": _j_ident(st, "scope", line_no), "vault_id": _j_ident(st, "vault", line_no)}, "AUTH")
    if op == "LOCK":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "res_id": _j_ident(st, "res", line_no), "ttl_s": _j_int(st, "ttl", line_no)}, "LOCK")
    if op == "GET":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "key_uri": _j_ident(st, "key", line_no)}, "GET")
    if op == "SQL":
        args_raw = st.get("args", [])
        if not isinstance(args_raw, list):
            raise VerifyError(line_no, "E03_BAD_SCALAR", "sql_args")
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "auth": _j_reg(st, "auth", line_no), "tpl_id": _j_ident(st, "tpl", line_no), "sql_args": [_j_sql_scalar(x, line_no) for x in args_raw]}, "SQL")
    if op == "SET":
        if "val" not in st: raise VerifyError(line_no, "E01_ARITY", "SET.val")
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "operand": _j_operand(st["val"], line_no)}, None)
    if op == "PUT":
        if "val" not in st: raise VerifyError(line_no, "E01_ARITY", "PUT.val")
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "auth": _j_reg(st, "auth", line_no), "key": _j_ident(st, "key", line_no), "val": _j_operand(st["val"], line_no)}, "PUT")
    if op == "DEL":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "auth": _j_reg(st, "auth", line_no), "target": _j_ident(st, "target", line_no)}, "DEL")
    if op == "POST":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "auth": _j_reg(st, "auth", line_no), "ep_id": _j_ident(st, "ep", line_no), "payload_ref": _j_reg_ref(st, "body", line_no)}, "POST")
    if op == "SEND":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "chan": _j_ident(st, "chan", line_no), "rcpt": _j_ident(st, "rcpt", line_no), "msg": _j_str(st, "msg", line_no)}, "SEND")
    if op == "PAY":
        ccy = st.get("ccy")
        if not isinstance(ccy, str) or not RE_CCY.match(ccy):
            raise VerifyError(line_no, "E06_BAD_CCY", str(ccy)[:16])
        return Stmt(line_no, op, {
            "dst": _j_reg(st, "dst", line_no), "auth": _j_reg(st, "auth", line_no),
            "amt": _j_int(st, "amt", line_no), "ccy": ccy,
            "to": _j_ident(st, "to", line_no), "idem": _j_ident(st, "idem", line_no),
        }, "PAY")
    if op == "RUN":
        args_raw = st.get("args", [])
        if not isinstance(args_raw, list):
            raise VerifyError(line_no, "E03_BAD_OPERAND", "run_args")
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "fn_id": _j_ident(st, "fn", line_no), "run_args": [_j_operand(x, line_no) for x in args_raw]}, "RUN")
    if op == "ASK":
        return Stmt(line_no, op, {"dst": _j_reg(st, "dst", line_no), "ref": _j_reg_ref(st, "ref", line_no), "prompt": _j_str(st, "prompt", line_no)}, "ASK")
    if op == "WAIT":
        return Stmt(line_no, op, {"ms": _j_int(st, "ms", line_no)}, "WAIT")
    if op in ("LOG", "WARN"):
        sev = st.get("sev")
        if not isinstance(sev, str) or sev not in SEV_TOKENS:
            raise VerifyError(line_no, "E06_BAD_SEV", str(sev)[:16])
        return Stmt(line_no, op, {"sev": sev, "ref": _j_reg_ref(st, "ref", line_no), "msg": _j_str(st, "msg", line_no)}, op)
    if op == "ERR":
        code = st.get("code")
        if not isinstance(code, str) or code not in ERR_TOKENS:
            raise VerifyError(line_no, "E06_BAD_ERR", str(code)[:16])
        return Stmt(line_no, op, {"code": code, "msg": _j_str(st, "msg", line_no)}, None)
    if op == "RET":
        ref_v = st.get("ref")
        if ref_v is None or ref_v == "NONE":
            return Stmt(line_no, op, {"ref": None}, None)
        return Stmt(line_no, op, {"ref": _j_reg_ref(st, "ref", line_no)}, None)
    if op == "IF":
        if "lhs" not in st or "rhs" not in st or "then" not in st:
            raise VerifyError(line_no, "E01_ARITY", "IF")
        cmp_op = st.get("cmp")
        if not isinstance(cmp_op, str) or cmp_op not in CMP_OPS:
            raise VerifyError(line_no, "E06_BAD_CMP", str(cmp_op)[:16])
        guard = _parse_json_step(st["then"], line_no, in_guard=True)
        return Stmt(line_no, "IF", {"op1": _j_operand(st["lhs"], line_no), "cmp": cmp_op, "op2": _j_operand(st["rhs"], line_no), "guard": guard}, guard.cap)

    raise VerifyError(line_no, "E07_BAD_OP", op[:16])


def parse_json_plan(payload: str | dict[str, Any]) -> tuple[set[str], list[Stmt]]:
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except Exception as exc:
            raise VerifyError(0, "E01_JSON_PARSE", type(exc).__name__)
    else:
        data = payload

    if not isinstance(data, dict) or not isinstance(data.get("needs"), list) or not isinstance(data.get("steps"), list):
        raise VerifyError(1, "E01_HEADER", "expected_needs_and_steps")

    declared: set[str] = set()
    for c in data["needs"]:
        if not isinstance(c, str):
            raise VerifyError(1, "E01_UNKNOWN_CAP", str(c)[:16])
        if c == "NONE" and len(data["needs"]) == 1:
            continue
        if c in IMPLICIT_OPS:
            raise VerifyError(1, "E01_IMPLICIT_OP", f"remove_{c}_from_needs_keep_in_steps")
        if c not in CAP_TOKENS:
            raise VerifyError(1, "E01_UNKNOWN_CAP", c[:16])
        if c in declared:
            raise VerifyError(1, "E01_HEADER", f"dup_cap:{c}")
        declared.add(c)

    steps = data["steps"]
    if not steps or len(steps) >= MAX_LINES:
        raise VerifyError(1, "E00_ENVELOPE", f"steps={len(steps)}")
    stmts = [_parse_json_step(st, idx) for idx, st in enumerate(steps, start=2)]
    return declared, stmts


def verify_ast(declared: set[str], stmts: list[Stmt], provide: dict[str, Any]) -> None:
    granted = set(provide.keys())
    used: set[str] = set()
    for c in declared:
        if c not in granted:
            raise VerifyError(1, "E10_CAP_DENIED", c)
    for s in stmts:
        if s.cap:
            used.add(s.cap)
            if s.cap not in granted:
                raise VerifyError(s.line, "E10_CAP_DENIED", s.cap)
            if s.cap not in declared:
                raise VerifyError(s.line, "E11_CAP_UNDECLARED", s.cap)
    over = declared - used
    if over:
        raise VerifyError(1, "E17_OVERDECLARED_CAP", ",".join(sorted(over)))

    reg_types: dict[str, str] = {}
    auth_scopes: dict[str, str] = {}

    def check_reg_used(reg: str, line_no: int) -> None:
        if reg not in reg_types:
            raise VerifyError(line_no, "E13_UNBOUND_REG", reg)

    def check_no_handle_taint(reg: str, op_name: str, line_no: int) -> None:
        check_reg_used(reg, line_no)
        if reg_types[reg] == "AuthHandle":
            raise VerifyError(line_no, "E22_HANDLE_TAINT", f"{reg}->{op_name}")

    def check_operand_regs(opnd: dict[str, Any], op_name: str, line_no: int, forbid_handle: bool = False) -> None:
        if opnd["kind"] == "reg_ref":
            if forbid_handle:
                check_no_handle_taint(opnd["reg"], op_name, line_no)
            else:
                check_reg_used(opnd["reg"], line_no)

    def check_auth(reg: str, op_name: str, line_no: int) -> None:
        check_reg_used(reg, line_no)
        if reg_types[reg] != "AuthHandle":
            raise VerifyError(line_no, "E19_TYPE_MISMATCH", f"{reg}!=AuthHandle")
        pol = provide.get(op_name, {})
        allowed_scopes = pol.get("allow_scopes")
        if allowed_scopes is not None and auth_scopes.get(reg) not in allowed_scopes:
            raise VerifyError(line_no, "E18_SCOPE_MISMATCH", f"{auth_scopes.get(reg)}->{op_name}")

    def check_stmt(s: Stmt) -> None:
        a = s.args
        if s.op == "IF":
            check_operand_regs(a["op1"], "IF", s.line, forbid_handle=True)
            check_operand_regs(a["op2"], "IF", s.line, forbid_handle=True)
            check_stmt(a["guard"])
            return
        if s.op in ("SQL", "PUT", "DEL", "POST", "PAY"):
            check_auth(a["auth"], s.op, s.line)
        if s.op == "SET":
            check_operand_regs(a["operand"], "SET", s.line, forbid_handle=True)
        elif s.op == "PUT":
            check_operand_regs(a["val"], "PUT", s.line, forbid_handle=True)
        elif s.op == "POST":
            check_no_handle_taint(a["payload_ref"][0], "POST", s.line)
        elif s.op == "RUN":
            for opnd in a["run_args"]:
                check_operand_regs(opnd, "RUN", s.line, forbid_handle=True)
        elif s.op == "ASK":
            check_no_handle_taint(a["ref"][0], "ASK", s.line)
        elif s.op in ("LOG", "WARN"):
            check_reg_used(a["ref"][0], s.line)
        elif s.op == "RET" and a["ref"] is not None:
            check_no_handle_taint(a["ref"][0], "RET", s.line)

        if "dst" in a:
            dst = a["dst"]
            if dst in reg_types:
                raise VerifyError(s.line, "E13_SSA_REASSIGN", dst)
            type_map = {
                "AUTH": "AuthHandle", "LOCK": "LockLease", "GET": "Doc",
                "SQL": "RowSet", "SET": "Scalar", "PUT": "StageReceipt",
                "DEL": "StageReceipt", "POST": "Doc", "SEND": "StageReceipt",
                "PAY": "StageReceipt", "RUN": "Doc", "ASK": "Scalar",
            }
            reg_types[dst] = type_map[s.op]
            if s.op == "AUTH":
                auth_scopes[dst] = a["scope"]

    for s in stmts:
        check_stmt(s)

    def check_policy(s: Stmt) -> None:
        a = s.args
        if s.op == "IF":
            check_policy(a["guard"])
            return
        pol = provide.get(s.op, {})
        if s.op == "AUTH":
            if "scopes" in pol and a["scope"] not in pol["scopes"]:
                raise VerifyError(s.line, "E20_POLICY_BOUND", f"scope:{a['scope']}")
            if "vault_ids" in pol and a["vault_id"] not in pol["vault_ids"]:
                raise VerifyError(s.line, "E20_POLICY_BOUND", f"vault:{a['vault_id']}")
        elif s.op == "SQL":
            if "allow_templates" in pol and a["tpl_id"] not in pol["allow_templates"]:
                raise VerifyError(s.line, "E14_POLICY_SQL", a["tpl_id"])
        elif s.op == "PAY":
            if "max_minor" in pol and a["amt"] > pol["max_minor"]:
                raise VerifyError(s.line, "E15_POLICY_PAY", f"{a['amt']}>{pol['max_minor']}")
            if a["amt"] <= 0:
                raise VerifyError(s.line, "E15_POLICY_PAY", f"{a['amt']}<=0")
            if "currencies" in pol and a["ccy"] not in pol["currencies"]:
                raise VerifyError(s.line, "E15_POLICY_PAY", f"ccy:{a['ccy']}")
            if "allow_beneficiaries" in pol and a["to"] not in pol["allow_beneficiaries"]:
                raise VerifyError(s.line, "E15_POLICY_PAY", f"to:{a['to']}")
        elif s.op == "POST":
            if "allow_endpoints" in pol and a["ep_id"] not in pol["allow_endpoints"]:
                raise VerifyError(s.line, "E20_POLICY_BOUND", f"ep:{a['ep_id']}")
        elif s.op == "LOCK":
            max_ttl = pol.get("max_ttl", 60)
            if a["ttl_s"] <= 0 or a["ttl_s"] > max_ttl:
                raise VerifyError(s.line, "E20_POLICY_BOUND", f"ttl:{a['ttl_s']}>{max_ttl}")
        elif s.op == "WAIT":
            max_ms = pol.get("max_ms", 5000)
            if a["ms"] <= 0 or a["ms"] > max_ms:
                raise VerifyError(s.line, "E20_POLICY_BOUND", f"wait:{a['ms']}>{max_ms}")
        elif s.op == "WARN":
            min_sev = pol.get("min_severity", "INFO")
            if SEV_TOKENS[a["sev"]] < SEV_TOKENS[min_sev]:
                raise VerifyError(s.line, "E20_POLICY_BOUND", f"sev:{a['sev']}<{min_sev}")

    for s in stmts:
        check_policy(s)

    for s in stmts[:-1]:
        if s.op in TERM_OPS:
            raise VerifyError(s.line, "E21_DEAD_CODE", s.op)
    if stmts[-1].op not in TERM_OPS:
        raise VerifyError(stmts[-1].line, "E16_NO_TERMINATOR", stmts[-1].op)


def _fmt_reg_ref_wire(rr: tuple[str, Optional[str]]) -> str:
    return f"{rr[0]}.{rr[1]}" if rr[1] else rr[0]


def _fmt_reg_ref_glyph(rr: tuple[str, Optional[str]]) -> str:
    g = REG_GLYPHS[rr[0]]
    return f"{g}.{rr[1]}" if rr[1] else g


def _fmt_operand_wire(opnd: dict[str, Any]) -> str:
    if opnd["kind"] == "reg_ref":
        return opnd["raw"]
    if opnd["type"] == "STR":
        return f'"{opnd["val"]}"'
    return opnd["val"]


def _fmt_operand_glyph(opnd: dict[str, Any]) -> str:
    if opnd["kind"] == "reg_ref":
        return _fmt_reg_ref_glyph((opnd["reg"], opnd["field"]))
    if opnd["type"] == "STR":
        return f'"{opnd["val"]}"'
    return opnd["val"]


def _fmt_stmt_wire(s: Stmt) -> str:
    a = s.args
    if s.op == "AUTH": return f"AUTH {a['dst']} {a['scope']} {a['vault_id']}"
    if s.op == "LOCK": return f"LOCK {a['dst']} {a['res_id']} {a['ttl_s']}"
    if s.op == "GET": return f"GET {a['dst']} {a['key_uri']}"
    if s.op == "SQL":
        tail = " ".join(f'"{x["val"]}"' if x["type"] == "STR" else x["val"] for x in a["sql_args"])
        return f"SQL {a['dst']} {a['auth']} {a['tpl_id']}" + (f" {tail}" if tail else "")
    if s.op == "SET": return f"SET {a['dst']} {_fmt_operand_wire(a['operand'])}"
    if s.op == "PUT": return f"PUT {a['dst']} {a['auth']} {a['key']} {_fmt_operand_wire(a['val'])}"
    if s.op == "DEL": return f"DEL {a['dst']} {a['auth']} {a['target']}"
    if s.op == "POST": return f"POST {a['dst']} {a['auth']} {a['ep_id']} {_fmt_reg_ref_wire(a['payload_ref'])}"
    if s.op == "SEND": return f'SEND {a["dst"]} {a["chan"]} {a["rcpt"]} "{a["msg"]}"'
    if s.op == "PAY": return f"PAY {a['dst']} {a['auth']} {a['amt']} {a['ccy']} {a['to']} {a['idem']}"
    if s.op == "RUN":
        tail = " ".join(_fmt_operand_wire(x) for x in a["run_args"])
        return f"RUN {a['dst']} {a['fn_id']}" + (f" {tail}" if tail else "")
    if s.op == "ASK": return f'ASK {a["dst"]} {_fmt_reg_ref_wire(a["ref"])} "{a["prompt"]}"'
    if s.op == "WAIT": return f"WAIT {a['ms']}"
    if s.op in ("LOG", "WARN"): return f'{s.op} {a["sev"]} {_fmt_reg_ref_wire(a["ref"])} "{a["msg"]}"'
    if s.op == "ERR": return f'ERR {a["code"]} "{a["msg"]}"'
    if s.op == "RET": return f"RET {_fmt_reg_ref_wire(a['ref']) if a['ref'] else 'NONE'}"
    if s.op == "IF": return f"IF {_fmt_operand_wire(a['op1'])} {a['cmp']} {_fmt_operand_wire(a['op2'])} {_fmt_stmt_wire(a['guard'])}"
    raise ValueError(f"Unknown op: {s.op}")


def emit_canonical_wire(declared: set[str], stmts: list[Stmt]) -> str:
    ordered = [op for op in OPCODES if op in declared]
    header = "NEED " + (" ".join(ordered) if ordered else "NONE")
    return "\n".join([header] + [_fmt_stmt_wire(s) for s in stmts])


def project_badge(declared: set[str]) -> tuple[str, int]:
    ordered = [op for op in OPCODES if op in declared]
    glyphs = "".join(GLYPHS[op] for op in ordered)
    max_tier = max((TIERS[op] for op in ordered), default=0)
    return f"🛡️[{glyphs}] {TIER_BADGES[max_tier]}", max_tier


def _project_stmt_body(s: Stmt) -> str:
    g = GLYPHS[s.op]
    a = s.args
    if s.op == "AUTH": return f"{g} {a['scope']} {a['vault_id']} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "LOCK": return f"{g} {a['res_id']} {a['ttl_s']}s ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "GET": return f"{g} {a['key_uri']} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "SQL":
        tail = " ".join(f'"{x["val"]}"' if x["type"] == "STR" else x["val"] for x in a["sql_args"])
        return f"{g} {REG_GLYPHS[a['auth']]} {a['tpl_id']}" + (f" {tail}" if tail else "") + f" ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "SET": return f"{g} {_fmt_operand_glyph(a['operand'])} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "PUT": return f"{g} {REG_GLYPHS[a['auth']]} {a['key']} {_fmt_operand_glyph(a['val'])} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "DEL": return f"{g}[⏸️STAGE] {REG_GLYPHS[a['auth']]} {a['target']} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "POST": return f"{g} {REG_GLYPHS[a['auth']]} {a['ep_id']} {_fmt_reg_ref_glyph(a['payload_ref'])} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "SEND": return f'{g}[⏸️STAGE] {a["chan"]} {a["rcpt"]} "{a["msg"]}" ➡️ {REG_GLYPHS[a["dst"]]}'
    if s.op == "PAY": return f"{g}[⏸️STAGE] {REG_GLYPHS[a['auth']]} {a['amt']} {a['ccy']} {a['to']} {a['idem']} ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "RUN":
        tail = " ".join(_fmt_operand_glyph(x) for x in a["run_args"])
        return f"{g} {a['fn_id']}" + (f" {tail}" if tail else "") + f" ➡️ {REG_GLYPHS[a['dst']]}"
    if s.op == "ASK": return f'{g} {_fmt_reg_ref_glyph(a["ref"])} "{a["prompt"]}" ➡️ {REG_GLYPHS[a["dst"]]}'
    if s.op == "WAIT": return f"{g} {a['ms']}ms"
    if s.op in ("LOG", "WARN"): return f'{g} {a["sev"]} {_fmt_reg_ref_glyph(a["ref"])} "{a["msg"]}"'
    if s.op == "ERR": return f'{g} {a["code"]} "{a["msg"]}"'
    if s.op == "RET": return f"{g} {_fmt_reg_ref_glyph(a['ref']) if a['ref'] else 'NONE'}"
    if s.op == "IF": return f"{g} {_fmt_operand_glyph(a['op1'])} {a['cmp']} {_fmt_operand_glyph(a['op2'])} ➜ {_project_stmt_body(a['guard'])}"
    raise ValueError(f"Unknown op: {s.op}")


def project_lines(declared: set[str], stmts: list[Stmt]) -> list[str]:
    badge, _ = project_badge(declared)
    out = [badge]
    for idx, s in enumerate(stmts, start=1):
        out.append(f"{idx} │ {_project_stmt_body(s)}")
    return out


def unproject_stmt_glyphs(line: str) -> str:
    body = line.split("│ ", 1)[1] if "│ " in line else line
    body = body.replace("[⏸️STAGE]", "")

    def swap_regs(text: str) -> str:
        for g, r in GLYPH_TO_REG.items():
            text = text.replace(g, r)
        return text

    if body.startswith(GLYPHS["IF"] + " "):
        cond, guard_part = body[len(GLYPHS["IF"]) + 1 :].split(" ➜ ", 1)
        return f"IF {swap_regs(cond)} {unproject_stmt_glyphs(guard_part)}"

    for g, op in GLYPH_TO_OP.items():
        if body.startswith(g + " "):
            rest = body[len(g) + 1 :]
            if " ➡️ " in rest:
                left, dst_g = rest.rsplit(" ➡️ ", 1)
                dst = GLYPH_TO_REG[dst_g.strip()]
                left = swap_regs(left)
                if op == "LOCK" and left.endswith("s"):
                    left = left[:-1]
                return f"{op} {dst} {left}"
            rest = swap_regs(rest)
            if op == "WAIT" and rest.endswith("ms"):
                rest = rest[:-2]
            return f"{op} {rest}"
    raise ValueError(f"Unrecognized projection line: {line}")


def unproject_lines(lines: list[str]) -> str:
    badge = lines[0]
    inner = badge.split("[", 1)[1].split("]", 1)[0]
    caps: list[str] = []
    i = 0
    while i < len(inner):
        matched = False
        for g, op in GLYPH_TO_OP.items():
            if inner.startswith(g, i):
                caps.append(op)
                i += len(g)
                matched = True
                break
        if not matched:
            raise ValueError(f"Unknown glyph at pos {i} in {badge}")
    header = "NEED " + (" ".join(caps) if caps else "NONE")
    body = [unproject_stmt_glyphs(ln) for ln in lines[1:]]
    return "\n".join([header] + body)


def _finalize(source_format: str, declared: set[str], stmts: list[Stmt]) -> VerifiedFrame:
    badge, max_tier = project_badge(declared)
    return VerifiedFrame(
        source_format=source_format,
        declared=declared,
        stmts=stmts,
        max_tier=max_tier,
        requires_hat=(max_tier >= 3),
        badge=badge,
        projection_lines=project_lines(declared, stmts),
        canonical_wire=emit_canonical_wire(declared, stmts),
    )


def verify_wire(wire: str, provide: dict[str, Any], *, strip_fences: bool = False) -> VerifiedFrame:
    text = strip_markdown_fences(wire) if strip_fences else wire
    declared, stmts = parse_wire(text)
    verify_ast(declared, stmts, provide)
    return _finalize("wire", declared, stmts)


def verify_json(payload: str | dict[str, Any], provide: dict[str, Any]) -> VerifiedFrame:
    declared, stmts = parse_json_plan(payload)
    verify_ast(declared, stmts, provide)
    return _finalize("json", declared, stmts)


def verify(payload: str | dict[str, Any], provide: dict[str, Any], *, strip_fences: bool = False) -> VerifiedFrame:
    if isinstance(payload, dict):
        return verify_json(payload, provide)
    text = strip_markdown_fences(payload) if strip_fences else payload.strip()
    if text.startswith("{"):
        return verify_json(text, provide)
    return verify_wire(text, provide, strip_fences=False)
