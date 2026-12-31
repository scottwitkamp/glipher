---
name: awp1-parity
description: >-
  Runbook to keep SPEC.md, src/awp1/core.py, and the embedded JS verifier in
  site/index.html in strict lockstep. Use whenever grammar rules, opcodes,
  error codes, verifier passes, or projections are modified or audited.
---

# AWP-1 Spec / Python / JS Parity Runbook

Use this procedure whenever changing `SPEC.md`, `src/awp1/core.py`, or `site/index.html`.

## Rules
1. `src/awp1/` must remain 100% Python stdlib-only.
2. Any change to grammar, error codes (`E00`–`E22`), 5-pass checks, or emoji projections MUST be applied identically across:
   - `SPEC.md`
   - `src/awp1/core.py`
   - `site/index.html` (embedded `<script>` verifier)

## Verification Steps
1. Run Python unit tests:
   ```powershell
   python -m unittest discover -s tests -v
   ```
2. Run CLI self-test:
   ```powershell
   awp1 selftest
   ```
3. Run shared vector parity check (`tests/vectors.json`, once present) against both `src/awp1/core.py` and the JS verifier extracted from `site/index.html`.
4. Verify all 6 interactive presets in `site/index.html` in a live browser with zero console errors.
