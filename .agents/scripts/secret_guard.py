"""Deterministic PreToolUse secret guard for AWP-1.

Reads Antigravity hook JSON from stdin and denies writes/commands that
touch .env files, embed API keys, or print $env:GEMINI_API_KEY.
"""

from __future__ import annotations

import json
import os
import re
import sys

SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{30,}"),
    re.compile(r"xai-[0-9A-Za-z\-_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9\-_]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

PRINT_KEY_PATTERN = re.compile(
    r"(?:echo|Write-Output|Write-Host|print|Get-ChildItem\s+Env:)\b.*GEMINI_API_KEY",
    re.IGNORECASE,
)


def deny(reason: str) -> None:
    print(json.dumps({"decision": "deny", "reason": reason}))
    sys.exit(0)


def allow() -> None:
    print(json.dumps({"decision": "allow"}))
    sys.exit(0)


def main() -> None:
    raw = sys.stdin.read().strip()
    if not raw:
        allow()
    try:
        payload = json.loads(raw)
    except Exception:
        allow()

    tc = payload.get("toolCall") or {}
    name = tc.get("name", "")
    args = tc.get("args") or {}

    if name in ("write_file", "edit_file"):
        path = str(args.get("Path") or "")
        base = os.path.basename(path).lower()
        if base == ".env" or base.startswith(".env."):
            deny("Blocked by awp1-secret-guard: never write .env files; use $env:GEMINI_API_KEY.")

        blobs: list[str] = []
        for k in ("Content", "Replacement"):
            if isinstance(args.get(k), str):
                blobs.append(args[k])
        for ed in args.get("Edits") or []:
            if isinstance(ed, dict) and isinstance(ed.get("Replacement"), str):
                blobs.append(ed["Replacement"])

        combined = "\n".join(blobs)
        for pat in SECRET_PATTERNS:
            if pat.search(combined):
                deny("Blocked by awp1-secret-guard: detected hardcoded secret/API key pattern.")

    elif name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        if PRINT_KEY_PATTERN.search(cmd):
            deny("Blocked by awp1-secret-guard: never print GEMINI_API_KEY to terminal logs.")
        for pat in SECRET_PATTERNS:
            if pat.search(cmd):
                deny("Blocked by awp1-secret-guard: detected literal API key in command.")

    allow()


if __name__ == "__main__":
    main()
