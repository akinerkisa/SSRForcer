from __future__ import annotations

from typing import Any, Dict


class ReportBuilder:
    SCHEMA_VERSION = "2.0"

    def build(
        self,
        findings,
        summary,
        analyses,
        flow,
        payloads,
        attempts,
        target_profile,
        graph,
        flow_insight,
        findings_by_target=None,
        report_mode: str = "full",
        meta: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        analyses_out = analyses
        payloads_out = payloads
        if report_mode == "compact":
            analyses_out = [self._compact_analysis(item) for item in analyses]
            payloads_out = {pid: self._compact_payload(item) for pid, item in (payloads or {}).items()}
        return {
            "schema_version": self.SCHEMA_VERSION,
            "findings": findings,
            "summary": summary,
            "report_mode": report_mode,
            "analyses": analyses_out,
            "flow": flow,
            "payloads": payloads_out,
            "attempts": attempts,
            "target_profile": target_profile,
            "graph": graph,
            "flow_insight": flow_insight,
            "findings_by_target": findings_by_target or {},
            "meta": meta or {},
            "legacy_findings": findings,
        }

    def _compact_analysis(self, item: Dict[str, Any]) -> Dict[str, Any]:
        response = dict((item or {}).get("response") or {})
        if "content" in response:
            response["content"] = None
        return {**item, "response": response}

    def _compact_payload(self, item: Dict[str, Any]) -> Dict[str, Any]:
        compact = dict(item or {})
        compact.pop("response_body", None)
        return compact
