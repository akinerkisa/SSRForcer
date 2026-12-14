import json
import subprocess
import sys
import uuid
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "compare_smoke_summaries.py"


def _run_compare(before: dict, after: dict, extra: list | None = None) -> int:
    tmp_root = ROOT / "outputs" / "test_tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex[:8]
    b = tmp_root / f"before_{token}.json"
    a = tmp_root / f"after_{token}.json"
    try:
        b.write_text(json.dumps(before), encoding="utf-8")
        a.write_text(json.dumps(after), encoding="utf-8")
        cmd = [sys.executable, str(SCRIPT), str(b), str(a)]
        if extra:
            cmd.extend(extra)
        return subprocess.run(
            cmd,
            cwd=ROOT,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
    finally:
        b.unlink(missing_ok=True)
        a.unlink(missing_ok=True)


def _case(
    name: str,
    *,
    total=0,
    confirmed=0,
    potential=0,
    caps=None,
):
    return {
        "name": name,
        "elapsed_ms": 1000,
        "total_findings": total,
        "confirmed_ssrf": confirmed,
        "potential_ssrf": potential,
        "request_count": 10,
        "attempt_count": 10,
        "payload_count": 5,
        "oob_wait_ms": 100,
        "capabilities": caps or [],
        "budget_utilization": {},
        "report_file": "",
    }


class SmokeCompareScriptTest(unittest.TestCase):
    def test_identical_strict_ok(self):
        data = {"cases": [_case("oob", total=1, confirmed=1, caps=["external_callback"])]}
        code = _run_compare(data, data, ["--strict"])
        self.assertEqual(code, 0)

    def test_strict_negative_fp_regression(self):
        before = {"cases": [_case("whitelist_safe", total=0)]}
        after = {"cases": [_case("whitelist_safe", total=1)]}
        code = _run_compare(before, after, ["--strict"])
        self.assertEqual(code, 2)

    def test_strict_confirm_drop(self):
        before = {"cases": [_case("oob", total=1, confirmed=1, caps=["external_callback"])]}
        after = {"cases": [_case("oob", total=1, confirmed=0, caps=["external_callback"])]}
        code = _run_compare(before, after, ["--strict"])
        self.assertEqual(code, 2)

    def test_strict_capability_loss(self):
        before = {
            "cases": [
                _case("internal", total=1, potential=1, caps=["internal_network"]),
            ]
        }
        after = {
            "cases": [
                _case("internal", total=1, potential=1, caps=[]),
            ]
        }
        code = _run_compare(before, after, ["--strict"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
