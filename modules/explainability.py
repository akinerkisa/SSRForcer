from __future__ import annotations

from typing import Dict, List


class ExplainabilityLayer:
    def enrich_finding(self, finding: Dict) -> Dict:
        finding = dict(finding or {})
        capabilities = finding.get("ssrf_capabilities") or []
        evidence = finding.get("evidence") or {}
        oob_events = evidence.get("oob_events") or []
        response_signals = evidence.get("response_signals") or []

        dominant = "response_signals"
        if oob_events:
            dominant = "oob_events"
        elif any(sig.get("name") == "cloud_metadata_signature" for sig in response_signals):
            dominant = "cloud_metadata_signature"
        elif any(sig.get("name") == "internal_ip_leakage" for sig in response_signals):
            dominant = "internal_ip_leakage"

        finding["explanation"] = {
            "verdict_reason": self._verdict_reason(finding, dominant),
            "dominant_evidence": dominant,
            "safety_model": "non_destructive_validation",
        }
        finding["recommended_next_steps"] = self._next_steps(capabilities, finding)
        return finding

    def _verdict_reason(self, finding: Dict, dominant: str) -> str:
        finding_type = finding.get("type", "potential_ssrf")
        if finding_type == "confirmed_ssrf" and dominant == "oob_events":
            return "OOB callback evidence directly confirmed server-side outbound interaction."
        if dominant == "cloud_metadata_signature":
            return "Response content matched cloud metadata markers strongly associated with SSRF."
        if dominant == "internal_ip_leakage":
            return "Response content exposed internal network indicators after payload execution."
        return "Multiple SSRF-related signals were correlated above the decision threshold."

    def _next_steps(self, capabilities: List[str], finding: Dict) -> List[str]:
        steps: List[str] = []
        if "external_callback" in capabilities:
            steps.append("Retry with delayed/asynchronous callback payloads to classify temporal behavior.")
        if "cloud_metadata" in capabilities:
            steps.append("Run low-depth metadata validation probes before attempting broader enumeration.")
        if "internal_network" in capabilities:
            steps.append("Use safe internal fingerprint probes to identify reachable local services.")
        if "protocol_smuggling" in capabilities:
            steps.append("Validate protocol-specific reachability with service-aware non-destructive templates.")
        if "file_access" in capabilities:
            steps.append("Confirm read-only file access indicators using harmless local file markers.")
        if not steps:
            steps.append("Review grouped payload evidence and rerun with adaptive mode enabled for stronger confirmation.")
        return steps
