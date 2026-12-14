"""
Redact http(s) URLs inside a JSON scan report for safer sharing.

Replaces host:port segments in URL-like strings with [REDACTED] while keeping paths/queries.

Usage:
  python scripts/redact_report.py -i outputs/report.json -o outputs/report.redacted.json
  python scripts/redact_report.py -i report.json   # writes to stdout
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


_URLISH = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def redact_string(s: str) -> str:
    def _sub(m: re.Match) -> str:
        u = m.group(0)
        return re.sub(
            r"//([^/?#]+)(?=[/?#]|$)",
            "//[REDACTED]",
            u,
            count=1,
        )

    return _URLISH.sub(_sub, s)


def walk(obj: Any) -> Any:
    if isinstance(obj, str):
        if _URLISH.search(obj):
            return redact_string(obj)
        return obj
    if isinstance(obj, list):
        return [walk(x) for x in obj]
    if isinstance(obj, dict):
        return {k: walk(v) for k, v in obj.items()}
    return obj


def main() -> int:
    p = argparse.ArgumentParser(description="Redact URLs in SSRForcer JSON reports.")
    p.add_argument("-i", "--input", required=True, help="Input JSON report path")
    p.add_argument("-o", "--output", default=None, help="Output path (default: stdout)")
    args = p.parse_args()

    raw = open(args.input, encoding="utf-8").read()
    data = json.loads(raw)
    out = walk(data)
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
