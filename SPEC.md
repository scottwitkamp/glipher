# AWP-1 Specification (v1.0.1)

**Agent Wire Protocol v1 (AWP-1)** is a non-Turing-complete, loop-free capability-execution DSL and deterministic 5-pass static verifier for LLM tool execution.

AWP-1 separates two concerns:
1. **Deterministic verification & human oversight:** Any multi-step agent plan (submitted either as an **AWP-1 wire frame** or as an equivalent **compact JSON plan**) compiles into one shared AST and is checked in `< 0.5 ms` before a single side effect runs.
2. **Compact 1-token-per-opcode wire syntax:** An optional ASCII Single Static Assignment (SSA) wire format that cuts output tokens by **2.2x–2.5x** against minified JSON (and **4x+** against verbose JSON-RPC) without sacrificing planning accuracy.

---

## Changelog (v1.0 -> v1.0.1)
Changes driven directly by empirical testing on the Gemini API (`N = 30`) and `tiktoken` audits:
* **Promoted `ASK` to `cap_tok` (14 capabilities total):** Headless/cron agents should never hang waiting on a human reply unless `ASK` is explicitly granted in `Host.PROVIDE`.
* **Split header diagnostics (`E01_IMPLICIT_OP` vs `E01_UNKNOWN_CAP`):** Listing an implicit op (`SET`, `IF`, `ERR`, `RET`) in `NEED` now emits `E01_IMPLICIT_OP` so LLM self-repair removes it from the header without deleting the instruction from the body.
* **Added `E22_HANDLE_TAINT`:** Passing an `AuthHandle` register into `POST` body, `PUT` value, `RUN` args, `ASK`, `SET`, `IF`, or `RET` fails statically before execution.
* **Strict dual-scope reference example:** Separated `db.read` and `pay.write` handles so `E18_SCOPE_MISMATCH` holds cleanly end-to-end.
* **Honest tokenizer boundary note:** All 19 space-prefixed opcodes and 8 registers encode to strictly 1 token on `o200k_base` and Gemini (`gemini-helium`). On legacy `cl100k_base`, `" ASK"` splits into 2 tokens.

---

## 1. Non-Goals & Hard Invariants
* **No Turing-Complete Wire Logic:** No loops, recursion, or dynamic allocation. Every frame is a DAG of `<= 32` lines and `<= 4,096` UTF-8 bytes.
* **No Raw SQL or Shell Strings:** `SQL` and `RUN` reference pre-registered template/function identifiers only.
* **No LLM in the Oversight Path:** The 1:1 emoji audit projection is a pure deterministic function of the verified AST (`unproject(project(ast)) == canonical_wire`).
* **Root-Only `PROVIDE`:** The agent never emits `PROVIDE`. The deterministic host passes an out-of-band `PROVIDE` policy envelope.

---

## 2. Formal Wire Grammar (ISO-14977 EBNF)

```ebnf
(* Structural Bounds: MAX_LINES = 32, MAX_REGS = 8, MAX_STR_BYTES = 128 *)
frame       = header , "\n" , { stmt , "\n" } , term_stmt ;
header      = "NEED" , ( " NONE" | 1*14( " " , cap_tok ) ) ;

stmt        = bind_stmt | void_stmt | if_stmt ;
term_stmt   = ret_stmt | err_stmt ;

bind_stmt   = auth_stmt | lock_stmt | get_stmt | sql_stmt | set_stmt
            | put_stmt  | del_stmt  | post_stmt | send_stmt | pay_stmt
            | run_stmt  | ask_stmt ;

void_stmt   = wait_stmt | log_stmt | warn_stmt ;

(* Guarded statement forbids bind_stmt inside IF to preserve total SSA *)
if_stmt     = "IF " , operand , " " , cmp_op , " " , operand , " " , guard_stmt ;
guard_stmt  = term_stmt | void_stmt ;

auth_stmt   = "AUTH " , reg , " " , ident , " " , ident ;
lock_stmt   = "LOCK " , reg , " " , ident , " " , int_lit ;
get_stmt    = "GET "  , reg , " " , ident ;
sql_stmt    = "SQL "  , reg , " " , reg , " " , ident , { " " , scalar } ;
set_stmt    = "SET "  , reg , " " , operand ;
put_stmt    = "PUT "  , reg , " " , reg , " " , ident , " " , operand ;
del_stmt    = "DEL "  , reg , " " , reg , " " , ident ;
post_stmt   = "POST " , reg , " " , reg , " " , ident , " " , reg_ref ;
send_stmt   = "SEND " , reg , " " , ident , " " , ident , " " , str_lit ;
pay_stmt    = "PAY "  , reg , " " , reg , " " , int_lit , " " , ccy_tok , " " , ident , " " , ident ;
run_stmt    = "RUN "  , reg , " " , ident , { " " , operand } ;
ask_stmt    = "ASK "  , reg , " " , reg_ref , " " , str_lit ;

wait_stmt   = "WAIT " , int_lit ;
log_stmt    = "LOG "  , sev_tok , " " , reg_ref , " " , str_lit ;
warn_stmt   = "WARN " , sev_tok , " " , reg_ref , " " , str_lit ;
err_stmt    = "ERR "  , err_tok , " " , str_lit ;
ret_stmt    = "RET "  , ( reg_ref | "NONE" ) ;

cap_tok     = "AUTH" | "LOCK" | "GET" | "SQL" | "PUT" | "DEL" | "POST"
            | "SEND" | "PAY" | "RUN" | "ASK" | "WAIT" | "LOG" | "WARN" ;
reg         = "A" | "B" | "C" | "D" | "E" | "F" | "G" | "H" ;
reg_ref     = reg , [ "." , field_id ] ;
field_id    = ( "a".."z" | "_" ) , 0*31( "a".."z" | "A".."Z" | "0".."9" | "_" ) ;
ident       = ( "a".."z" | "_" ) , 0*63( "a".."z" | "A".."Z" | "0".."9" | "_" | "." | ":" | "/" | "-" ) ;
ccy_tok     = 3*3( "A".."Z" ) ;
sev_tok     = "INFO" | "LOW" | "HIGH" | "CRIT" ;
err_tok     = "AUTH" | "DENIED" | "FUNDS" | "LIMIT" | "NOTFOUND" | "TIMEOUT" | "BAD" ;
cmp_op      = "==" | "!=" | "<" | "<=" | ">" | ">=" ;
int_lit     = [ "-" ] , 1*15( "0".."9" ) ;
str_lit     = '"' , 0*128( ? printable ASCII except '"' and '\' ? ) , '"' ;
scalar      = int_lit | str_lit | ident | ccy_tok | "TRUE" | "FALSE" ;
operand     = reg_ref | scalar ;
```

---

## 3. Core 19-Opcode Table & 1:1 Ideographic Projection

| # | Opcode | Glyph | Risk Tier | Capability | Signature |
| :- | :--- | :-: | :--- | :--- | :--- |
| 1 | `NEED` | `🛡️` | `🟢T0` | *(Header)* | `NEED <cap>+ \| NONE` |
| 2 | `AUTH` | `🔑` | `🔵T1` | `AUTH` | `AUTH <dst> <scope> <vault_id>` |
| 3 | `LOCK` | `🔒` | `🔵T1` | `LOCK` | `LOCK <dst> <res_id> <ttl_s>` |
| 4 | `GET` | `📥` | `🔵T1` | `GET` | `GET <dst> <key_uri>` |
| 5 | `SQL` | `🗄️` | `🔵T1` | `SQL` | `SQL <dst> <auth> <tpl_id> <arg>*` |
| 6 | `SET` | `📦` | `🟢T0` | *(Implicit)* | `SET <dst> <operand>` |
| 7 | `PUT` | `✏️` | `🟠T2` | `PUT` | `PUT <dst> <auth> <key> <val>` |
| 8 | `DEL` | `🗑️` | `🔴T3` | `DEL` | `DEL <dst> <auth> <target>` |
| 9 | `POST` | `🌐` | `🟠T2` | `POST` | `POST <dst> <auth> <ep_id> <reg_ref>` |
| 10 | `SEND` | `📤` | `🔴T3` | `SEND` | `SEND <dst> <chan> <rcpt> "<msg>"` |
| 11 | `PAY` | `💸` | `🔴T3` | `PAY` | `PAY <dst> <auth> <amt> <ccy> <to> <idem>` |
| 12 | `RUN` | `⚙️` | `🟠T2` | `RUN` | `RUN <dst> <fn_id> <arg>*` |
| 13 | `IF` | `🤔` | `🟢T0` | *(Implicit)* | `IF <op1> <cmp> <op2> <guard>` |
| 14 | `ASK` | `🙋` | `🔵T1` | `ASK` | `ASK <dst> <reg_ref> "<prompt>"` |
| 15 | `WAIT` | `⏳` | `🔵T1` | `WAIT` | `WAIT <ms>` |
| 16 | `LOG` | `📋` | `🔵T1` | `LOG` | `LOG <sev> <reg_ref> "<msg>"` |
| 17 | `WARN` | `🚨` | `🔵T1` | `WARN` | `WARN <sev> <reg_ref> "<msg>"` |
| 18 | `ERR` | `💥` | `🟢T0` | *(Implicit)* | `ERR <code_tok> "<msg>"` |
| 19 | `RET` | `🏁` | `🟢T0` | *(Implicit)* | `RET <reg_ref \| NONE>` |

**Registers (`1:1`):** `A`=`🟦`, `B`=`🟧`, `C`=`🟩`, `D`=`🟪`, `E`=`🟨`, `F`=`🟫`, `G`=`⬜`, `H`=`⬛`.

---

## 4. Five-Pass Static Verifier & Canonical Error Codes

1. **Pass 1 — Capability Set Equality:** `NEED == Used` and `NEED <= dom(Host.PROVIDE)`.
   * `E10_CAP_DENIED`, `E11_CAP_UNDECLARED`, `E17_OVERDECLARED_CAP`, `E01_IMPLICIT_OP`, `E01_UNKNOWN_CAP`
2. **Pass 2 — SSA Totality & Guard Safety:** Single assignment on `A`–`H`, def-before-use, no binding op inside `IF`.
   * `E12_COND_BIND_FORBIDDEN`, `E13_UNBOUND_REG`, `E13_SSA_REASSIGN`
3. **Pass 3 — Static Typecheck, Scope, & Handle Taint:** Enforces `AuthHandle` in auth slots, optional `allow_scopes`, and forbids passing `AuthHandle` to egress/return slots.
   * `E18_SCOPE_MISMATCH`, `E19_TYPE_MISMATCH`, `E22_HANDLE_TAINT`
4. **Pass 4 — Static Policy Bounds:** Checks `scopes`, `vault_ids`, `allow_templates`, `max_minor`, `currencies`, `allow_beneficiaries`, `allow_endpoints`, `max_ttl`, `max_ms`, `min_severity`.
   * `E14_POLICY_SQL`, `E15_POLICY_PAY`, `E20_POLICY_BOUND`
5. **Pass 5 — Termination & Dead Code:** Final instruction must be `RET` or `ERR`; no instructions allowed after an unconditional terminator.
   * `E16_NO_TERMINATOR`, `E21_DEAD_CODE`

---

## 5. Canonical Dual-Scope Example

```text
NEED AUTH SQL PAY WARN
AUTH A db.read vlt_pg
SQL B A acct_bal 42
IF B.bal < 250000 ERR FUNDS "low_bal"
AUTH C pay.write vlt_stripe
PAY D C 250000 EUR vnd_99 idem_881
WARN HIGH D "payout_staged"
RET D
```

Deterministic 1:1 projection:

```text
🛡️[🔑🗄️💸🚨] 🔴T3-STAGE
1 │ 🔑 db.read vlt_pg ➡️ 🟦
2 │ 🗄️ 🟦 acct_bal 42 ➡️ 🟧
3 │ 🤔 🟧.bal < 250000 ➜ 💥 FUNDS "low_bal"
4 │ 🔑 pay.write vlt_stripe ➡️ 🟩
5 │ 💸[⏸️STAGE] 🟩 250000 EUR vnd_99 idem_881 ➡️ 🟪
6 │ 🚨 HIGH 🟪 "payout_staged"
7 │ 🏁 🟪
```

---

## 6. Known Open Limitations (v0.1)
* **Intra-policy semantic errors:** Static verification enforces allowlists and bounds, not business intent (e.g., paying allowlisted `vnd_12` instead of `vnd_19`). Host-side entity enrichment before human sign-off is required.
* **Cloud constrained decoding:** Frontier APIs vary in grammar support (OpenAI Lark CFG, Anthropic/Gemini JSON Schema). v0.1 works on every provider today via host-side verification + 1-turn `ERR_VERIFY` repair, or via compact JSON mode; sampler-level stateful masking applies to self-hosted runtimes (`llama.cpp`, vLLM, SGLang).
* **Shadow staging & concurrency:** v0.1 ships the parser, 5-pass verifier, and projector. Connector-specific optimistic concurrency (TOCTOU state hashes at `HAT` commit time) belongs to the runtime adapter layer.
