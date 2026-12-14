"""
SSRForcer test suite runner.

This module runs deterministic SSRF test cases against a local mock harness
to verify SSRForcer's detection/evidence correlation behavior.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from utils.config import Config
from utils.logger import setup_logger

from main import SSRForcer
from modules.suite_harness import SSRFMockHarness


logger = setup_logger("SSRForcerSuite")


@dataclass(frozen=True)
class SuiteCase:
    case_id: str
    target_url: str
    deep: bool
    expected: Callable[[Dict[str, Any]], Tuple[bool, str]]


def _has_indicator(analyses: List[Dict[str, Any]], indicator_type: str) -> bool:
    for a in analyses:
        for ind in a.get("indicators", []) or []:
            if ind.get("type") == indicator_type:
                return True
    return False


def _has_finding_type(findings: List[Dict[str, Any]], finding_type: str) -> bool:
    return any(f.get("type") == finding_type for f in findings)


async def run_suite(*, harness_port: int = 9091, oob_port: int = None, suite_output: str = None) -> Dict[str, Any]:
    # Speed up suite by reducing rate limiting and timeouts locally.
    prev_rate_limit = Config.RATE_LIMIT_DELAY
    prev_timeout = Config.REQUEST_TIMEOUT
    Config.RATE_LIMIT_DELAY = 0.0
    Config.REQUEST_TIMEOUT = 6

    if oob_port is None:
        oob_port = Config.OOB_SERVER_PORT

    harness = SSRFMockHarness(port=harness_port, oob_port=oob_port)
    await harness.start()

    try:
        cases: List[SuiteCase] = []

        base = harness.base_url

        cases.append(
            SuiteCase(
                case_id="query_oob_http_confirmed",
                target_url=f"{base}/suite/query/oob?url=http://example.com/safe",
                deep=False,
                expected=lambda r: (
                    _has_finding_type(r["findings"], "confirmed_ssrf"),
                    "Expected confirmed_ssrf finding via OOB callback." if not _has_finding_type(r["findings"], "confirmed_ssrf") else "Confirmed.",
                ),
            )
        )

        cases.append(
            SuiteCase(
                case_id="query_internal_ip_indicator",
                target_url=f"{base}/suite/query/internal?dest=127.0.0.1",
                deep=False,
                expected=lambda r: (
                    _has_indicator(r["analyses"], "internal_ip"),
                    "Expected internal_ip indicator in analyses." if not _has_indicator(r["analyses"], "internal_ip") else "Indicator found.",
                ),
            )
        )

        cases.append(
            SuiteCase(
                case_id="query_cloud_metadata_indicator",
                target_url=f"{base}/suite/query/cloud?data=169.254.169.254",
                deep=False,
                expected=lambda r: (
                    _has_indicator(r["analyses"], "cloud_metadata"),
                    "Expected cloud_metadata indicator in analyses." if not _has_indicator(r["analyses"], "cloud_metadata") else "Indicator found.",
                ),
            )
        )

        cases.append(
            SuiteCase(
                case_id="query_whitelist_filter_indicator",
                target_url=f"{base}/suite/query/whitelist?url=https://example.com/safe",
                deep=False,
                expected=lambda r: (
                    _has_indicator(r["analyses"], "whitelist_filter"),
                    "Expected whitelist_filter indicator in analyses." if not _has_indicator(r["analyses"], "whitelist_filter") else "Indicator found.",
                ),
            )
        )

        cases.append(
            SuiteCase(
                case_id="form_oob_http_confirmed",
                target_url=f"{base}/suite/form_template",
                deep=True,
                expected=lambda r: (
                    _has_finding_type(r["findings"], "confirmed_ssrf"),
                    "Expected confirmed_ssrf finding via form injection OOB callback." if not _has_finding_type(r["findings"], "confirmed_ssrf") else "Confirmed.",
                ),
            )
        )

        cases.append(
            SuiteCase(
                case_id="json_recursive_oob_http_confirmed",
                target_url=f"{base}/suite/json_template",
                deep=True,
                expected=lambda r: (
                    _has_finding_type(r["findings"], "confirmed_ssrf"),
                    "Expected confirmed_ssrf finding via recursive JSON injection." if not _has_finding_type(r["findings"], "confirmed_ssrf") else "Confirmed.",
                ),
            )
        )

        results: List[Dict[str, Any]] = []
        suite_pass = 0

        for case in cases:
            logger.info(f"Running suite case: {case.case_id}")

            # Run SSRForcer on one case at a time to keep correlation clean.
            ssrforcer = SSRForcer(
                oob_domain=None,
                oob_port=oob_port,
                use_interactsh=False,
                interactsh_path=None,
                interactsh_server=None,
                enable_exploitation=False,
                test_methods=["POST"],
                oob_wait_time_http=0.8,
                oob_wait_time_interactsh=0.6,
            )

            # IMPORTANT: methods list is controlled by SSRForcer.test_url (patched in main.py).
            findings, analyses, summary = await ssrforcer.run(
                urls=[case.target_url],
                deep=case.deep,
                output_file=None,
                suite_case_id=case.case_id,
            )

            report = {
                "case_id": case.case_id,
                "target_url": case.target_url,
                "deep": case.deep,
                "findings": findings,
                "analyses": analyses,
                "summary": summary,
            }

            ok, reason = case.expected(report)
            report["pass"] = ok
            report["reason"] = reason

            if ok:
                suite_pass += 1
            results.append(report)

        suite_result = {
            "suite_id": "ssrfforcerv1",
            "total_cases": len(cases),
            "passed_cases": suite_pass,
            "failed_cases": len(cases) - suite_pass,
            "cases": results,
        }

        if suite_output:
            with open(suite_output, "w", encoding="utf-8") as f:
                json.dump(suite_result, f, indent=2, default=str)
            logger.info(f"Suite report written: {suite_output}")

        return suite_result
    finally:
        await harness.stop()
        Config.RATE_LIMIT_DELAY = prev_rate_limit
        Config.REQUEST_TIMEOUT = prev_timeout

