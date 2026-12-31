---
name: awp1-bench
description: >-
  Runbook for running AWP-1 kill-test benchmarks and updating README.md or
  site/index.html with verified measurements only. Use when benchmarking cloud
  or local models or updating benchmark tables.
---

# AWP-1 Honest Benchmark Runbook

Use this procedure when running `benchmarks/awp1_killtest_v2.py` or updating benchmark numbers.

## Hard Rules
1. **Never** publish estimated, extrapolated, or invented numbers. Every metric in `README.md` or `site/index.html` MUST come from a raw CSV/JSONL artifact saved in `benchmarks/`.
2. **Never** hardcode, store in files, or print API keys. Only read `$env:GEMINI_API_KEY` from the environment.
3. Always report caveats honestly (e.g., single-turn cloud RTT overhead, reasoning tax on smaller models, tokenizer quirks).

## Steps
1. Verify `$env:GEMINI_API_KEY` is set without printing its value:
   ```powershell
   if ($env:GEMINI_API_KEY) { "GEMINI_API_KEY is set" } else { "MISSING GEMINI_API_KEY" }
   ```
2. Run the kill-test script and write raw outputs (`*.csv`, `*.jsonl`) directly into `benchmarks/`.
3. Compute summary metrics deterministically from the saved CSV (`pass@1`, mean API output tokens, minified `o200k_base` tokens, mean/p50/p95 RTT, fence leaks).
4. Update `benchmarks/README.md`, `README.md`, and `site/index.html` together so all tables match the raw CSVs.
