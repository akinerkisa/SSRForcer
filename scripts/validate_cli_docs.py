"""
Ensure README.md documents every long option from `python main.py --help`.

Usage:
  python scripts/validate_cli_docs.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


def extract_help_flags(root: Path) -> set[str]:
    proc = subprocess.run(
        [sys.executable, "main.py", "--help"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr or proc.stdout or "main.py --help failed")
    text = proc.stdout
    flags: set[str] = set()
    for m in re.finditer(r"(?:^|\s)(--[a-z][a-z0-9-]*)\b", text, flags=re.MULTILINE):
        opt = m.group(1)
        if opt == "--help":
            continue
        flags.add(opt[2:])
    return flags


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    readme = (root / "README.md").read_text(encoding="utf-8")
    try:
        flags = extract_help_flags(root)
    except Exception as e:
        print(f"[error] {e}", file=sys.stderr)
        return 1

    missing = sorted(f for f in flags if f"--{f}" not in readme)
    if missing:
        print("[fail] README.md missing CLI mentions for:", ", ".join(f"--{m}" for m in missing))
        return 1

    for sub in ("doctor", "report-summary", "smoke"):
        if sub not in readme:
            print(f"[fail] README.md should mention task command: {sub}")
            return 1

    print(f"[ok] README.md covers {len(flags)} argparse options and task commands.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
