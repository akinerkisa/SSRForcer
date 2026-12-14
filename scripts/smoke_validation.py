from __future__ import annotations

import os
import time
import subprocess
import sys
import urllib.request
import json
import uuid
from pathlib import Path


RENIKAPP_PORT = 5001
RENIKAPP_BASE = f"http://127.0.0.1:{RENIKAPP_PORT}"
TARGETS = [
    {
        "name": "oob",
        "url": f"{RENIKAPP_BASE}/ssrf/query/oob?url=test",
        "expect_confirmed_min": 1,
    },
    {
        "name": "oob_async",
        "url": f"{RENIKAPP_BASE}/ssrf/query/oob_async?url=test&delay_ms=250",
        "expect_confirmed_min": 1,
    },
    {
        "name": "internal",
        "url": f"{RENIKAPP_BASE}/ssrf/query/internal?url=test",
        "expect_capability": "internal_network",
    },
    {
        "name": "cloud",
        "url": f"{RENIKAPP_BASE}/ssrf/query/cloud?url=test",
        "expect_capability": "cloud_metadata",
    },
    {
        "name": "whitelist_bypass_matrix",
        "url": f"{RENIKAPP_BASE}/ssrf/query/whitelist_bypass_matrix?url=test",
        "expect_capability": "internal_network",
        "extra_args": ["--adaptive", "--max-requests-per-param", "140", "--max-adaptive-requests", "40"],
    },
    {
        "name": "bypass_matrix",
        "url": f"{RENIKAPP_BASE}/ssrf/query/bypass_matrix?url=test",
        "expect_capability": "internal_network",
        "extra_args": ["--max-requests-per-param", "140"],
    },
    {
        "name": "error_internal",
        "url": f"{RENIKAPP_BASE}/ssrf/query/error_internal?url=test",
        "expect_capability": "internal_network",
        "extra_args": ["--max-requests-per-param", "140"],
    },
    {
        "name": "header_internal",
        "url": f"{RENIKAPP_BASE}/ssrf/query/header_internal?probe=1",
        "expect_capability": "internal_network",
        "extra_args": ["--adaptive", "--max-requests-per-param", "160", "--max-adaptive-requests", "45"],
    },
    {
        "name": "whitelist_safe",
        "url": f"{RENIKAPP_BASE}/ssrf/query/whitelist_safe?url=test",
        "expect_total": 0,
    },
    {
        "name": "error_safe",
        "url": f"{RENIKAPP_BASE}/ssrf/query/error_safe?url=test",
        "expect_total": 0,
    },
    {
        "name": "safe_no_evidence",
        "url": f"{RENIKAPP_BASE}/ssrf/query/safe_no_evidence?url=test",
        "expect_total": 0,
    },
]


def wait_for_http(url: str, timeout_seconds: float = 10.0) -> bool:
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                return 200 <= resp.status < 500
        except Exception:
            time.sleep(0.2)
    return False


def validate_report(report_path: Path, target: dict) -> int:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    summary = data.get("summary") or {}
    findings = data.get("findings") or []

    expected_total = target.get("expect_total")
    if expected_total is not None and summary.get("total_findings") != expected_total:
        print(f"[FAIL] {target['name']}: expected total {expected_total}, got {summary.get('total_findings')}")
        return 3

    expected_confirmed_min = target.get("expect_confirmed_min")
    if expected_confirmed_min is not None and summary.get("confirmed_ssrf", 0) < expected_confirmed_min:
        print(f"[FAIL] {target['name']}: expected confirmed >= {expected_confirmed_min}, got {summary.get('confirmed_ssrf', 0)}")
        return 4

    expected_capability = target.get("expect_capability")
    if expected_capability is not None:
        if not any(expected_capability in (finding.get("ssrf_capabilities") or []) for finding in findings):
            print(f"[FAIL] {target['name']}: expected capability {expected_capability} not found")
            return 5

    print(f"[OK] {target['name']}")
    return 0


def build_case_summary(report_path: Path, target: dict, elapsed_ms: int) -> dict:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    summary = data.get("summary") or {}
    findings = data.get("findings") or []
    capabilities = sorted({cap for finding in findings for cap in (finding.get("ssrf_capabilities") or [])})
    return {
        "name": target["name"],
        "url": target["url"],
        "elapsed_ms": elapsed_ms,
        "total_findings": summary.get("total_findings", 0),
        "confirmed_ssrf": summary.get("confirmed_ssrf", 0),
        "potential_ssrf": summary.get("potential_ssrf", 0),
        "request_count": summary.get("request_count", 0),
        "attempt_count": summary.get("attempt_count", 0),
        "payload_count": summary.get("payload_count", 0),
        "oob_wait_ms": summary.get("oob_wait_ms", 0),
        "capabilities": capabilities,
        "budget_utilization": {
            "requests_per_payload": round((summary.get("request_count", 0) / max(summary.get("payload_count", 1), 1)), 2),
        },
        "report_file": str(report_path),
    }


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    outputs = root / "outputs"
    outputs.mkdir(exist_ok=True)
    summary_output = outputs / "smoke_summary.json"
    renikapp_dir = root / "renikApp"

    env = os.environ.copy()
    env["RENIKAPP_PORT"] = str(RENIKAPP_PORT)
    env["RENIKAPP_DEBUG"] = "0"
    env["SSRFORCER_OOB_PORT"] = "8080"

    run_id = uuid.uuid4().hex[:8]

    server = subprocess.Popen(
        [sys.executable, "app.py"],
        cwd=renikapp_dir,
        env=env,
    )

    try:
        if not wait_for_http(f"{RENIKAPP_BASE}/ssrf/health", timeout_seconds=12.0):
            return 2

        case_summaries = []
        for idx, target in enumerate(TARGETS, start=1):
            output_file = outputs / f"smoke_{idx}_{run_id}.json"
            cmd = [
                sys.executable,
                "main.py",
                "-u",
                target["url"],
                "--no-exploit",
                "--oob-port",
                "8080",
                "--report-mode",
                "compact",
                "-o",
                str(output_file),
            ]
            cmd.extend(target.get("extra_args", []))
            started = time.time()
            completed = subprocess.run(cmd, cwd=root, check=False, timeout=90)
            elapsed_ms = int((time.time() - started) * 1000)
            if completed.returncode != 0:
                return completed.returncode
            validation_code = validate_report(output_file, target)
            if validation_code != 0:
                return validation_code
            case_summaries.append(build_case_summary(output_file, target, elapsed_ms))
        summary_output.write_text(json.dumps({"cases": case_summaries}, indent=2), encoding="utf-8")
        print(f"[OK] summary -> {summary_output}")
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
