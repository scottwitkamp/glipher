# AWP-1 Repository Rules (`AGENTS.md`)

Always-active project rules for developing AWP-1 (`v0.1.x`, `SPEC v1.0.1`).

## Project Positioning
- **Open-source v0.1 (MIT):** Honest developer tool and community-feedback build. No enterprise sales pitch, no SaaS tiers, no fabricated claims.
- **Deterministic first:** Use deterministic code, explicit schemas, and strict validation wherever errors cost money, data, or trust.
- **Zero dependencies in core:** `src/awp1/` MUST remain 100% Python 3.10+ standard library only. Never add third-party packages to `pyproject.toml` core dependencies.

## Lockstep & Parity Invariant
- Whenever the grammar, opcodes, error codes, or 5-pass verifier logic change, keep all three synchronized in the same change:
  1. `SPEC.md`
  2. `src/awp1/core.py`
  3. `site/index.html` (embedded JS 5-pass verifier)
- Verify lockstep with the shared test vectors (`tests/vectors.json` once added) and `python -m unittest discover -s tests -v`.

## Security & Secrets
- **Never** write, commit, or print API keys, tokens, or secrets in any file, script, commit, or terminal log.
- Always read Gemini credentials strictly from `$env:GEMINI_API_KEY` (never `.env` files checked into the repo).
- Keep `.gitignore` blocking `.env*`, key files, caches, and build artifacts.

## Benchmarks & Honesty
- **Never** publish estimated, extrapolated, or invented benchmark metrics.
- Every published number in `README.md` or `site/index.html` MUST trace directly to a raw CSV/JSONL artifact in `benchmarks/`.
- Report caveats honestly (e.g., single-turn cloud RTT overhead, tokenizer nuances, untested smaller models).

## Workflow & Communication
- Communicate in **Dutch**, concise and structured, executing **one task at a time** and waiting for confirmation before advancing.
- When giving a command or prompt meant for another app or terminal window, explicitly state:
  1. Which app/window to use
  2. Same conversation or new conversation
  3. Whether a restart is required
- Include the exact verification command, exit code, and observed output in every completion report.
