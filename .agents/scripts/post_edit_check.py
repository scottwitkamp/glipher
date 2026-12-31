"""Deterministic PostToolUse test check for AWP-1.

Runs unit tests silently when Python source or test files are modified.
Outputs valid empty JSON on stdout per Antigravity hooks contract.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def main() -> None:
    raw = sys.stdin.read().strip()
    try:
        payload = json.loads(raw) if raw else {}
    except Exception:
        print("{}")
        return

    tc = payload.get("toolCall") or {}
    args = tc.get("args") or {}
    path = str(args.get("Path") or "").replace("\\", "/").lower()

    if "/src/awp1/" in path or "/tests/" in path:
        repo_root = Path(__file__).resolve().parents[2]
        env = os.environ.copy()
        env["PYTHONPATH"] = str(repo_root / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0:
            sys.stderr.write(f"[awp1-post-test] unittest failed:\n{proc.stderr}\n")

    print("{}")


if __name__ == "__main__":
    main()
