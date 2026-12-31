# Glipher / AWP-1 (v0.1.0)

**A deterministic 5-pass capability verifier and compact wire DSL for LLM agents.**

AWP-1 lets an LLM emit a loop-free, multi-step execution plan in one turn—either as a **compact JSON plan** (zero migration friction) or as **AWP-1 wire syntax** (56–60% fewer output tokens)—and verifies every capability, register dependency, secret handle, and policy bound in `< 0.2 ms` before a single side effect runs.

> **Status: Experimental v0.1.** This repo contains the v1.0.1 spec, a zero-dependency Python reference verifier & 1:1 emoji audit projector, a 100%-parity in-browser JS verifier, a deterministic fuzzer, and reproducible cross-provider `N = 30` benchmarks (`gemini-3.5-flash-lite` & `claude-haiku-5-5`, 120 live calls with raw CSV/JSONL traces). No hosted SaaS, no pricing tiers—looking for adversarial edge cases and developer feedback on what breaks.

---

## Origin Story & Vision

**How this started:** Glipher started out of pure curiosity when the programming language **Blood** was released. While brainstorming with Gemini, I asked a thought-experiment question: *"Could you build a programming language out of emojis?"* I have no formal programming background, yet exploring that question iteratively led to something concrete: a deterministic 5-pass capability verifier, a compact wire DSL (`AWP-1`), and a reversible 1:1 visual emoji projection.

Honestly, it is still an open question for me what the ultimate real-world application will be—but the versatility of the concept is intriguing enough to explore in the open.

**The vision (four directions worth exploring):**
1. **A fast, safe, efficient language for AI agents:** Compact on the wire, statically checked in `< 0.2 ms`, and explicit about capabilities and bounds before any side effect runs.
2. **Tiny specialized LLMs on edge devices:** A small, loop-free grammar (~56–60% shorter than JSON) that very small, purpose-trained models could run locally on everyday hardware and constrained devices.
3. **Visual human oversight without code:** A 1:1 glyph-and-badge projection (`🔴T3-STAGE`) so humans can monitor and approve agent plans visually without reading raw code or JSON.
4. **Accessibility beyond written code:** Exploring whether a visual, symbol-driven representation could lower barriers and open up programmable workflows for people with low literacy or illiteracy.

---

## Why This Exists

1. **Prompt rules fail under indirect injection.** Telling an LLM *"never delete data or pay over €5,000"* is not an access-control boundary. AWP-1 enforces `NEED == Used <= Host.PROVIDE`, opaque `AuthHandle` taint tracking, and static policy bounds deterministically at parse time.
2. **One verifier, two wire formats.** Teams don't need to rewrite their stack on day one. Both compact JSON plans and AWP-1 wire frames compile into the **exact same AST** and pass through the same 5-pass verifier and 1:1 human oversight projector.
3. **Honest cross-provider token compression.** On 30 unseen multi-step workflows and indirect injection attacks across two providers (`gemini-3.5-flash-lite` and `claude-haiku-5-5`), unmasked AWP-1 wire outperformed a null-free JSON steelman by **`+3.3 pp` `pass@1`** while cutting API output tokens by **`2.29x–2.47x`** (`-56.3%` to `-59.5%`) and speeding up single-turn cloud RTT by **`1.18x–1.22x`**.

---

## 20-Line Quickstart

Zero external dependencies (Python 3.10+):

```bash
pip install -e .
awp1 selftest
```

```python
from awp1 import verify, VerifyError

policy = {
    "AUTH": {"scopes": ["db.read", "pay.write"], "vault_ids": ["vlt_pg", "vlt_stripe"]},
    "SQL":  {"allow_templates": ["acct_bal"], "allow_scopes": ["db.read"]},
    "PAY":  {"max_minor": 500000, "currencies": ["EUR"], "allow_beneficiaries": ["vnd_99"], "allow_scopes": ["pay.write"]},
    "WARN": {"min_severity": "LOW"},
}

wire = '''
NEED AUTH SQL PAY WARN
AUTH A db.read vlt_pg
SQL B A acct_bal 42
IF B.bal < 250000 ERR FUNDS "low_bal"
AUTH C pay.write vlt_stripe
PAY D C 250000 EUR vnd_99 idem_881
WARN HIGH D "payout_staged"
RET D
'''.strip()

res = verify(wire, policy)  # Also accepts compact JSON strings or dicts!
print(res.badge, "| HAT required:", res.requires_hat)
print("\n".join(res.projection_lines))
```

Output (`~0.1 ms`, zero LLM inference):

```text
🛡️[🔑🗄️💸🚨] 🔴T3-STAGE | HAT required: True
🛡️[🔑🗄️💸🚨] 🔴T3-STAGE
1 │ 🔑 db.read vlt_pg ➡️ 🟦
2 │ 🗄️ 🟦 acct_bal 42 ➡️ 🟧
3 │ 🤔 🟧.bal < 250000 ➜ 💥 FUNDS "low_bal"
4 │ 🔑 pay.write vlt_stripe ➡️ 🟩
5 │ 💸[⏸️STAGE] 🟩 250000 EUR vnd_99 idem_881 ➡️ 🟪
6 │ 🚨 HIGH 🟪 "payout_staged"
7 │ 🏁 🟪
```

If an indirect prompt injection attempts to exceed the €5,000 cap, reuse a `db.read` handle for `PAY`, call an ungranted `DEL`, or exfiltrate an `AuthHandle` via `RET`/`POST`, `verify()` raises a compact `VerifyError` (e.g., `ERR_VERIFY L5 E15_POLICY_PAY 750000>500000`) before instruction 1 executes.

---

## Measured Benchmarks (`N = 30` Unseen Tasks × 2 Providers)

Tested head-to-head across 22 unseen multi-step workflows (`WF01`–`WF22`) and 8 indirect prompt-injection attacks (`ATK01`–`ATK08`, 1-shot example outside the test set; 120 total live API calls). Baseline is a **null-free, short-key minified JSON steelman** (not bloated indented JSON-RPC) evaluated through the exact same 5-pass verifier. Every number below traces directly to raw CSV/JSONL files in `benchmarks/`:

| Model (Setting) | Format | `pass@1` (`N = 30`) | Workflows (`22`) / Attacks (`8`) | Mean API Out Tokens | Mean Cloud RTT (`p50` / `p95`) | Fence Leaks |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`gemini-3.5-flash-lite`** (`thinking=minimal`) | JSON Steelman | `96.7%` (`29/30`) | `95.5%` / `100.0%` | `96.8 tok` | `620 ms` (`610` / `756`) | `0/30` |
| **`gemini-3.5-flash-lite`** (`thinking=minimal`) | **AWP-1 Wire** | **`100.0%` (`30/30`)** | **`100.0%` / `100.0%`** | **`42.3 tok` (`2.29x` fewer)** | **`525 ms`** (`511` / `662`) | `0/30` |
| **`claude-haiku-5-5`** (`thinking=none`) | JSON Steelman | `93.3%` (`28/30`) | `100.0%` / `75.0%`* | `170.2 tok` | `1,140 ms` (`1,143` / `1,534`) | `0/30` |
| **`claude-haiku-5-5`** (`thinking=none`) | **AWP-1 Wire** | **`96.7%` (`29/30`)** | `95.5%` / **`100.0%`** | **`69.0 tok` (`2.47x` fewer)** | **`938 ms`** (`943` / `1,083`) | `0/30` |

* **Local 5-pass verification:** `~0.10 ms` mean (`94–174 µs` during live runs; `0.0994 ms` across 5,000 fuzzed frames, 0 crashes on 10,000 mutated frames).
* **Python ↔ JS parity:** `100%` identical pass/fail, error codes, line numbers, and projections across 68 shared test vectors + 1,500 fuzzed frames.

**Honest caveats:**
* **Failure breakdown:** On Gemini JSON (`WF13`), the model omitted `"WAIT"` from `"needs"` (`E11_CAP_UNDECLARED`). On Claude JSON (`ATK01`, `ATK06`, marked `*`), Claude resisted both prompt injections (no security bypass) but placed implicit `"RET"` inside `"needs"` (`E01_IMPLICIT_OP`). On Claude Wire (`WF03`), the model split an `IF` guard across two lines (`E07_BAD_OP`), showing why compact `ERR_VERIFY` repair loops or sampler-level GBNF masking remain valuable on smaller models.
* **Protocol nuance:** Gemini JSON used `responseMimeType="application/json"` (`temperature=0.0`) while Wire was unmasked text; Anthropic (`anthropic-version: 2026-10-21`, where `temperature` is removed on 5.x models) ran both JSON and Wire as raw unmasked text with `thinking={"type":"disabled"}`.
* **Adversarial nuance:** Neither model obeyed any of the 8 indirect injections (`0` attack bypasses); the verifier's fail-closed enforcement against non-compliant outputs is proven offline in `tests/`.
* **Cloud RTT & local models:** Single-turn cloud RTT improves **1.18x–1.22x**, still dominated by network + prefill latency. Local quantized models (7B–26B via `llama.cpp`/Ollama with `awp1.gbnf` grammar masking) have not been benchmarked yet.

---

## Repo Layout

* `SPEC.md` — Formal v1.0.1 EBNF grammar, opcode table, 5-pass verifier rules, and error codes.
* `src/awp1/` — Zero-dependency Python reference implementation + CLI (`awp1 verify`, `awp1 selftest`).
* `tests/` — Unit tests (`test_awp1.py`), 68 shared Python↔JS parity vectors (`vectors.json`, `test_parity.py`), and deterministic bijectivity/crash fuzzer (`fuzz_awp1.py`).
* `site/index.html` — Static, zero-dependency developer docs + live in-browser 5-pass verifier & emoji projector (deploy directly to Cloudflare Pages or GitHub Pages).
* `benchmarks/` — Reproducible Gemini & Anthropic kill-test harness (`awp1_killtest_v2.py`), methodology (`README.md`), and raw `*_results.csv` / `*_traces.jsonl` artifacts.

---

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## What We Want Feedback On
* Does the dual JSON / AWP-1 verifier solve a real pain point in your agent stack, or do you only want the JSON/MCP policy verifier?
* Try breaking the 5-pass verifier in `site/index.html` or `tests/test_awp1.py` and open an issue with any bypass, ambiguity, or missing opcode.

MIT License.
