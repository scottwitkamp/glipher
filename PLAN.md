# AWP-1 Development Plan (`PLAN.md`)

Stapsgewijs ontwikkelplan voor AWP-1 v0.1 (één taak tegelijk uitvoeren).

## Taak 1 — Setup vastleggen *(afgerond)*
- Repository volledig lezen en Git-repo initialiseren + directorystructuur opzetten (`.gitignore`, `AGENTS.md`, `PLAN.md`, `.agents/`).
- Editable install en basisverificatie draaien:
  - `pip install -e .`
  - `python -m unittest discover -s tests -v`
  - `awp1 selftest`

## Taak 2 — Pariteit & Browser-check *(afgerond)*
- Gedeelde testvectoren (`tests/vectors.json`) opzetten zodat Python (`src/awp1/core.py`) en de JS-verifier in `site/index.html` 100% identieke uitkomsten geven (PASS/FAIL, foutcode, regelnummer, projectie).
- Alle pariteitsverschillen tussen Python en JS verhelpen (lockstep met `SPEC.md`).
- Alle 6 presets van `site/index.html` live in de browser verifiëren (0 console errors).

## Taak 3 — Fuzz-test *(afgerond)*
- `tests/fuzz_awp1.py` bouwen en draaien:
  - Duizenden geldige random AST's genereren voor 100% bijectie (`unproject_lines(project_lines(ast)) == canonical_wire`) en JSON/wire-pariteit.
  - Duizenden gemuteerde ongeldige frames testen voor 0 onverwachte crashes (uitsluitend nette `VerifyError`) en gemiddelde verificatietijd `< 1 ms`.

## Taak 4 — Extra benchmarks *(4a afgerond; 4b wacht op lokale laptop)*
- **4a *(afgerond)*:** Twee kleinere/snelle cloudmodellen cross-provider live gemeten via `benchmarks/awp1_killtest_v2.py` (`N=30`, 120 live API-calls totaal, ruwe CSV + JSONL opgeslagen in `benchmarks/`):
  - `gemini-3.5-flash-lite` (`thinking=minimal`): AWP-1 Wire `100.0%` `pass@1` (`30/30`, `42.3` tokens, `525 ms` RTT) vs. JSON `96.7%` (`29/30`, `96.8` tokens, `620 ms` RTT) → `+3.3 pp`, `2.29x` minder output tokens, `1.18x` snellere RTT.
  - `claude-haiku-5-5` (`thinking=none`): AWP-1 Wire `96.7%` `pass@1` (`29/30`, `69.0` tokens, `938 ms` RTT) vs. JSON `93.3%` (`28/30`, `170.2` tokens, `1,140 ms` RTT) → `+3.3 pp`, `2.47x` minder output tokens, `1.22x` snellere RTT.
- **4b *(geparkeerd tot lokale laptop klaar is)*:** `grammars/awp1.gbnf` toevoegen + lokale `llama.cpp`/Ollama ondersteuning en echte lokale snelheids- en `pass@1`-meting uitvoeren.

## Taak 5 — Publiceren voor adoptie *(volgende)*
- `README.md` en `site/index.html` bijwerken met uitsluitend gemeten resultaten uit `benchmarks/`.
- Push naar GitHub en `site/` live zetten op Cloudflare Pages om developer-feedback op te halen voor de v0.2-richting (JSON/MCP-proxy vs. lokale GBNF-kit).
