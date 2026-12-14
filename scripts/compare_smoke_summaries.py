"""
Compare two outputs/smoke_summary.json snapshots for regression triage.

Usage:
  python scripts/compare_smoke_summaries.py outputs/smoke_summary.json outputs/smoke_summary_prev.json
  python scripts/compare_smoke_summaries.py before.json after.json --json
  python scripts/compare_smoke_summaries.py before.json after.json --strict
  python scripts/compare_smoke_summaries.py before.json after.json --brief
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# Mirrors scripts/smoke_validation.TARGETS expectations for --strict regression checks.
NEGATIVE_CASES: Set[str] = frozenset({"whitelist_safe", "error_safe", "safe_no_evidence"})
MIN_CONFIRM_CASES: Set[str] = frozenset({"oob", "oob_async"})
REQUIRED_CAPABILITY: Dict[str, str] = {
    "internal": "internal_network",
    "cloud": "cloud_metadata",
    "whitelist_bypass_matrix": "internal_network",
    "bypass_matrix": "internal_network",
    "error_internal": "internal_network",
    "header_internal": "internal_network",
}


def _load(path: Path) -> dict:
    if not path.is_file():
        raise FileNotFoundError(str(path))
    return json.loads(path.read_text(encoding="utf-8"))


def _index_cases(data: dict) -> Dict[str, dict]:
    cases = data.get("cases") or []
    out: Dict[str, dict] = {}
    for c in cases:
        name = c.get("name")
        if isinstance(name, str):
            out[name] = c
    return out


def _num_delta(before: Any, after: Any) -> Optional[float]:
    if isinstance(before, (int, float)) and isinstance(after, (int, float)):
        return float(after) - float(before)
    return None


def _fmt_delta(d: Optional[float], suffix: str = "") -> str:
    if d is None:
        return "n/a"
    if abs(d) < 1e-9:
        return f"0{suffix}"
    sign = "+" if d > 0 else ""
    return f"{sign}{d:.2f}{suffix}"


def _cap_diff(before: List[str], after: List[str]) -> Tuple[Set[str], Set[str]]:
    sb, sa = set(before or []), set(after or [])
    return sa - sb, sb - sa


def collect_regressions(
    prev: Dict[str, dict],
    cur: Dict[str, dict],
) -> List[str]:
    msgs: List[str] = []
    names = sorted(set(prev.keys()) | set(cur.keys()))
    for name in names:
        a, b = prev.get(name), cur.get(name)
        if a is None:
            msgs.append(f"[new] case {name!r} appeared in after (missing in before)")
            continue
        if b is None:
            msgs.append(f"[drop] case {name!r} missing in after (was in before)")
            continue

        if name in NEGATIVE_CASES:
            tb = int(a.get("total_findings") or 0)
            ta = int(b.get("total_findings") or 0)
            if ta > tb:
                msgs.append(
                    f"[neg] {name}: total_findings increased {tb} -> {ta} (false-positive risk)"
                )

        if name in MIN_CONFIRM_CASES:
            cb = int(a.get("confirmed_ssrf") or 0)
            ca = int(b.get("confirmed_ssrf") or 0)
            if ca < cb:
                msgs.append(
                    f"[confirm] {name}: confirmed_ssrf dropped {cb} -> {ca}"
                )

        req = REQUIRED_CAPABILITY.get(name)
        if req:
            caps_b = list(a.get("capabilities") or [])
            caps_a = list(b.get("capabilities") or [])
            had = req in set(caps_b)
            has = req in set(caps_a)
            if had and not has:
                msgs.append(
                    f"[cap] {name}: lost required capability {req!r} "
                    f"(before {caps_b}, after {caps_a})"
                )
            tb = int(a.get("total_findings") or 0)
            ta = int(b.get("total_findings") or 0)
            if ta < tb:
                msgs.append(
                    f"[findings] {name}: total_findings dropped {tb} -> {ta}"
                )
    return msgs


def build_diff_rows(
    prev: Dict[str, dict], cur: Dict[str, dict]
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    names = sorted(set(prev.keys()) | set(cur.keys()))
    for name in names:
        a, b = prev.get(name), cur.get(name)
        if a is None or b is None:
            rows.append(
                {
                    "name": name,
                    "status": "new" if a is None else "removed",
                    "before": a,
                    "after": b,
                }
            )
            continue
        add_c, rem_c = _cap_diff(
            list(a.get("capabilities") or []),
            list(b.get("capabilities") or []),
        )
        rows.append(
            {
                "name": name,
                "status": "ok",
                "deltas": {
                    "elapsed_ms": _num_delta(
                        a.get("elapsed_ms"), b.get("elapsed_ms")
                    ),
                    "total_findings": _num_delta(
                        a.get("total_findings"), b.get("total_findings")
                    ),
                    "confirmed_ssrf": _num_delta(
                        a.get("confirmed_ssrf"), b.get("confirmed_ssrf")
                    ),
                    "potential_ssrf": _num_delta(
                        a.get("potential_ssrf"), b.get("potential_ssrf")
                    ),
                    "request_count": _num_delta(
                        a.get("request_count"), b.get("request_count")
                    ),
                    "attempt_count": _num_delta(
                        a.get("attempt_count"), b.get("attempt_count")
                    ),
                    "payload_count": _num_delta(
                        a.get("payload_count"), b.get("payload_count")
                    ),
                    "oob_wait_ms": _num_delta(
                        a.get("oob_wait_ms"), b.get("oob_wait_ms")
                    ),
                },
                "capabilities_added": sorted(add_c),
                "capabilities_removed": sorted(rem_c),
            }
        )
    return rows


def build_brief_line(rows: List[Dict[str, Any]], regressions: List[str]) -> str:
    """Single-line summary for logs and dashboards."""
    n_new = sum(1 for r in rows if r.get("status") == "new")
    n_rem = sum(1 for r in rows if r.get("status") == "removed")
    n_changed = 0
    sum_elapsed = 0.0
    worst: Optional[Tuple[float, str]] = None
    for r in rows:
        if r.get("status") != "ok":
            continue
        d = r.get("deltas") or {}
        edgy = bool(r.get("capabilities_added") or r.get("capabilities_removed"))
        if not edgy:
            for v in d.values():
                if isinstance(v, (int, float)) and abs(float(v)) > 1e-9:
                    edgy = True
                    break
        if edgy:
            n_changed += 1
        em = d.get("elapsed_ms")
        if isinstance(em, (int, float)):
            sum_elapsed += float(em)
            if worst is None or abs(float(em)) > abs(worst[0]):
                worst = (float(em), r["name"])
    tail = ""
    if worst is not None:
        tail = f" worst_elapsed_ms_case={worst[1]}({worst[0]:+.0f})"
    return (
        f"smoke_compare brief regressions={len(regressions)} cases_new={n_new} "
        f"cases_removed={n_rem} cases_with_changes={n_changed} "
        f"sum_elapsed_ms_delta={sum_elapsed:.0f}{tail}"
    )


def print_human(rows: List[Dict[str, Any]], before_label: str, after_label: str) -> None:
    print(f"Compare: {before_label} -> {after_label}")
    print()
    for row in rows:
        name = row["name"]
        st = row.get("status")
        if st == "new":
            print(f"  [{name}] NEW in after (no baseline row)")
            continue
        if st == "removed":
            print(f"  [{name}] REMOVED in after (was only in before)")
            continue
        d = row.get("deltas") or {}
        print(f"  [{name}]")
        for key in (
            "elapsed_ms",
            "total_findings",
            "confirmed_ssrf",
            "potential_ssrf",
            "request_count",
            "attempt_count",
            "payload_count",
            "oob_wait_ms",
        ):
            delta = d.get(key)
            if delta is None:
                continue
            print(f"    {key}: {_fmt_delta(delta)}")
        add = row.get("capabilities_added") or []
        rem = row.get("capabilities_removed") or []
        if add:
            print(f"    capabilities +: {', '.join(add)}")
        if rem:
            print(f"    capabilities -: {', '.join(rem)}")
        print()


def main() -> int:
    p = argparse.ArgumentParser(
        description="Compare two smoke_summary.json files (see scripts/smoke_validation.py)."
    )
    p.add_argument("before", type=Path, help="Baseline JSON (e.g. saved smoke_summary)")
    p.add_argument("after", type=Path, help="Current JSON")
    p.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable diff JSON to stdout",
    )
    p.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if regression heuristics fire (aligned with smoke matrix expectations)",
    )
    p.add_argument(
        "--brief",
        action="store_true",
        help="Print only one summary line (no per-case table); still respects --json/--strict",
    )
    args = p.parse_args()

    try:
        data_a = _load(args.before)
        data_b = _load(args.after)
    except (OSError, json.JSONDecodeError) as e:
        print(f"[error] {e}", file=sys.stderr)
        return 1

    prev = _index_cases(data_a)
    cur = _index_cases(data_b)
    rows = build_diff_rows(prev, cur)
    regressions = collect_regressions(prev, cur)

    brief_text = build_brief_line(rows, regressions)
    if args.json:
        out = {
            "before": str(args.before.resolve()),
            "after": str(args.after.resolve()),
            "brief": brief_text,
            "rows": rows,
            "regressions": regressions,
        }
        print(json.dumps(out, indent=2))
    elif args.brief:
        print(brief_text)
    else:
        print_human(rows, str(args.before), str(args.after))
        if regressions:
            print("Regressions (--strict checks):")
            for line in regressions:
                print(f"  {line}")
        else:
            print("Regressions (--strict checks): none")

    if args.strict and regressions:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
