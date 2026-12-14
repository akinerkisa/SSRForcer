from typing import List, Dict, Set, Tuple
from collections import defaultdict
import uuid
from utils.logger import setup_logger
from modules.ssrf_verdict import decide_verdict

logger = setup_logger()


class ResultCorrelator:
    
    def __init__(self):
        self.correlations: Dict[str, List[Dict]] = defaultdict(list)
        self.ssrf_findings: List[Dict] = []
        self.payload_evidence: Dict[str, Dict] = {}
        self._finding_index: Dict[Tuple[str, str, str], Dict] = {}
    
    def correlate_with_oob(self, analyses: List[Dict], oob_monitor) -> List[Dict]:
        findings = []
        for analysis in analyses:
            response = analysis.get('response', {})
            payload_info = response.get('payload_info', {})
            payload_id = payload_info.get('payload_id') or payload_info.get('unique_id')
            if not payload_id:
                continue
            self._record_payload_evidence(payload_id, response, analysis, oob_monitor)
            if oob_monitor.has_callback(payload_id):
                finding = self._upsert_finding(
                    target_url=payload_info.get('base_url') or response.get('url'),
                    parameter=payload_info.get('param_name'),
                    vuln_type='confirmed_ssrf',
                    confidence='high',
                    payload_info=payload_info,
                    analysis=analysis,
                    oob_monitor=oob_monitor,
                )
                if finding not in findings:
                    findings.append(finding)
        return findings
    
    def correlate_response_patterns(self, analyses: List[Dict]) -> List[Dict]:
        findings = []
        # Detection-first: admit anything flagged SSRF; decide_verdict (below) is the single
        # authority that labels each finding confirmed / probable / generic.
        ssrf_analyses = [a for a in analyses if a.get('is_ssrf')]

        for analysis in ssrf_analyses:
            response = analysis.get('response', {})
            payload_info = response.get('payload_info', {})
            payload_id = payload_info.get('payload_id') or payload_info.get('unique_id')
            if not self._is_response_evidence_strong_enough(analysis):
                continue
            if payload_id:
                self._record_payload_evidence(payload_id, response, analysis, None)
            if payload_id and any(
                f for f in self.ssrf_findings
                if f.get('parameter') == payload_info.get('param_name')
                and f.get('target_url') == (payload_info.get('base_url') or response.get('url'))
                and payload_id in f.get('evidence', {}).get('payload_ids', [])
                and f.get('type') == 'confirmed_ssrf'
            ):
                continue

            finding = self._upsert_finding(
                target_url=payload_info.get('base_url') or response.get('url'),
                parameter=payload_info.get('param_name'),
                vuln_type='potential_ssrf',
                confidence=analysis.get('confidence', 'medium'),
                payload_info=payload_info,
                analysis=analysis,
                oob_monitor=None,
            )
            if finding not in findings:
                findings.append(finding)
        return findings

    def _is_response_evidence_strong_enough(self, analysis: Dict) -> bool:
        """Conservative gate for response-only SSRF findings (no OOB confirmation)."""
        signal_names = {s.get("name") for s in (analysis.get("signals") or [])}
        score = float(analysis.get("signal_score") or 0.0)

        # Light admission filter: let any discriminating signal through, then decide_verdict
        # assigns the tier (proof-backed -> probable/confirmed, else generic). Kept permissive
        # on purpose so detection recall stays high; dedup bounds each param to one finding.
        discriminating = {
            "internal_ip_leakage", "cloud_metadata_signature", "connection_error_ssrf_hint",
            "baseline_differential", "structured_diff",
        }
        if signal_names & discriminating:
            return True
        return score >= 55.0

    def _upsert_finding(self, target_url: str, parameter: str, vuln_type: str, confidence: str, payload_info: Dict, analysis: Dict, oob_monitor=None) -> Dict:
        key = (
            target_url or "unknown",
            parameter or "unknown",
            payload_info.get("injection_point") or payload_info.get("param_type") or "unknown",
        )
        finding = self._finding_index.get(key)
        if not finding:
            finding = {
                "finding_id": uuid.uuid4().hex[:12],
                "target_url": target_url,
                "parameter": parameter,
                "injection_point": payload_info.get("injection_point") or payload_info.get("param_type"),
                "type": vuln_type,
                "confidence": confidence,
                # backward-compat aliases
                "url": target_url,
                "param_name": parameter,
                "payload": payload_info.get("payload"),
                "payload_category": payload_info.get("category"),
                "unique_id": payload_info.get("payload_id") or payload_info.get("unique_id"),
                "indicators": [],
                "evidence": {
                    "payload_ids": [],
                    "attempt_ids": [],
                    "request_ids": [],
                    "oob_events": [],
                    "response_signals": [],
                },
                "metadata": {
                    "protocols": [],
                    "variants": [],
                    "trigger_count": 0,
                    "temporal_behavior": [],
                    "response_evidence_score": 0.0,
                    "reproducibility": "single_variant",
                },
                "ssrf_capabilities": [],
            }
            self._finding_index[key] = finding
            self.ssrf_findings.append(finding)
        else:
            if vuln_type == "confirmed_ssrf":
                finding["type"] = "confirmed_ssrf"
                finding["confidence"] = "high"

        payload_id = payload_info.get("payload_id") or payload_info.get("unique_id")
        if payload_id and payload_id not in finding["evidence"]["payload_ids"]:
            finding["evidence"]["payload_ids"].append(payload_id)
        attempt_id = payload_info.get("attempt_id")
        if attempt_id and attempt_id not in finding["evidence"]["attempt_ids"]:
            finding["evidence"]["attempt_ids"].append(attempt_id)
        request_id = payload_info.get("request_id")
        if request_id and request_id not in finding["evidence"]["request_ids"]:
            finding["evidence"]["request_ids"].append(request_id)
        if payload_info.get("protocol") and payload_info.get("protocol") not in finding["metadata"]["protocols"]:
            finding["metadata"]["protocols"].append(payload_info.get("protocol"))
        if payload_info.get("variant_id") and payload_info.get("variant_id") not in finding["metadata"]["variants"]:
            finding["metadata"]["variants"].append(payload_info.get("variant_id"))
        finding["metadata"]["trigger_count"] = len(finding["evidence"]["payload_ids"])

        for sig in analysis.get("signals", []):
            sig_key = (payload_id, sig.get("name"))
            seen = {(s.get("payload_id"), s.get("name")) for s in finding["evidence"]["response_signals"]}
            if sig_key not in seen:
                finding["evidence"]["response_signals"].append({"payload_id": payload_id, **sig})
                finding["indicators"].append({"type": sig.get("name"), "score": sig.get("score")})
                finding["metadata"]["response_evidence_score"] += float(sig.get("score") or 0.0)

        if oob_monitor and payload_id:
            events = oob_monitor.get_oob_events(payload_id)
            known_event_ids = {e.get("event_id") for e in finding["evidence"]["oob_events"]}
            for evt in events:
                if evt.get("event_id") not in known_event_ids:
                    finding["evidence"]["oob_events"].append(evt)
            finding["oob_stats"] = oob_monitor.get_payload_stats(payload_id)
            if finding["evidence"]["oob_events"]:
                finding["callback_info"] = finding["evidence"]["oob_events"][0]
            for evt in finding["evidence"]["oob_events"]:
                temporal = ((evt.get("raw_request") or {}).get("temporal_classification"))
                if temporal and temporal not in finding["metadata"]["temporal_behavior"]:
                    finding["metadata"]["temporal_behavior"].append(temporal)

        # Deterministic adjudication (detection-first: label, never drop).
        variant_count = max(
            len(finding["metadata"].get("variants") or []),
            len(finding["evidence"].get("payload_ids") or []),
        )
        if variant_count >= 2:
            finding["metadata"]["reproducibility"] = "multi_variant"
        verdict = decide_verdict(finding["evidence"]["response_signals"], variant_count)
        finding["verdict"] = verdict["verdict"]
        finding["verdict_reasons"] = verdict["reasons"]

        if finding["type"] == "confirmed_ssrf" or finding["evidence"]["oob_events"]:
            finding["type"] = "confirmed_ssrf"
            finding["confidence"] = "high"
            finding["verdict"] = "confirmed"
        elif verdict["verdict"] == "generic":
            finding["type"] = "generic_candidate"
            finding["confidence"] = "low"
        else:
            finding["type"] = "potential_ssrf"
            finding["confidence"] = verdict["confidence"]
        self._update_capabilities(finding, payload_info, analysis)

        return finding

    def _record_payload_evidence(self, payload_id: str, response: Dict, analysis: Dict, oob_monitor=None) -> None:
        slot = self.payload_evidence.setdefault(
            payload_id,
            {
                "url": response.get("url"),
                "param": (response.get("payload_info") or {}).get("param_name"),
                "variant": (response.get("payload_info") or {}).get("variant_id"),
                "signals": [],
                "oob_events": [],
            },
        )
        seen = {(s.get("name"), s.get("payload_id")) for s in slot["signals"]}
        for sig in analysis.get("signals", []):
            skey = (sig.get("name"), payload_id)
            if skey not in seen:
                slot["signals"].append({"payload_id": payload_id, **sig})
        if oob_monitor:
            slot["oob_events"] = oob_monitor.get_oob_events(payload_id)

    def _update_capabilities(self, finding: Dict, payload_info: Dict, analysis: Dict) -> None:
        caps = set(finding.get("ssrf_capabilities") or [])
        category = payload_info.get("category", "")
        protocol = payload_info.get("protocol", "")
        sig_names = {s.get("name") for s in analysis.get("signals", [])}

        if category == "external_callback" or "oob_callback" in sig_names:
            caps.add("external_callback")
        if category in {"internal_ip", "localhost"} or "internal_ip_leakage" in sig_names:
            caps.add("internal_network")
        if category == "cloud_metadata" or "cloud_metadata_signature" in sig_names:
            caps.add("cloud_metadata")
        if protocol == "file" or category == "file_protocol":
            caps.add("file_access")
        if protocol in {"gopher", "dict", "ftp"} or category in {"gopher_protocol", "dict_protocol", "ftp_protocol"}:
            caps.add("protocol_smuggling")

        finding["ssrf_capabilities"] = sorted(caps)
    
    def group_by_parameter(self, findings: List[Dict]) -> Dict[str, List[Dict]]:
        grouped = defaultdict(list)
        
        for finding in findings:
            param_name = finding.get('param_name', 'unknown')
            grouped[param_name].append(finding)
        
        return dict(grouped)
    
    def group_by_url(self, findings: List[Dict]) -> Dict[str, List[Dict]]:
        grouped = defaultdict(list)
        
        for finding in findings:
            url = finding.get('url', 'unknown')
            grouped[url].append(finding)
        
        return dict(grouped)
    
    def get_summary(self) -> Dict:
        total_findings = len(self.ssrf_findings)
        confirmed = len([f for f in self.ssrf_findings if f.get('type') == 'confirmed_ssrf'])
        potential = len([f for f in self.ssrf_findings if f.get('type') == 'potential_ssrf'])
        generic = len([f for f in self.ssrf_findings if f.get('type') == 'generic_candidate'])
        
        by_confidence = {
            'high': len([f for f in self.ssrf_findings if f.get('confidence') == 'high']),
            'medium': len([f for f in self.ssrf_findings if f.get('confidence') == 'medium']),
            'low': len([f for f in self.ssrf_findings if f.get('confidence') == 'low'])
        }
        
        by_category = defaultdict(int)
        for finding in self.ssrf_findings:
            category = finding.get('payload_category', 'unknown')
            by_category[category] += 1
        
        return {
            'total_findings': total_findings,
            'confirmed_ssrf': confirmed,
            'potential_ssrf': potential,
            'generic_candidate': generic,
            'by_confidence': by_confidence,
            'by_category': dict(by_category),
            'payloads_tracked': len(self.payload_evidence),
        }
    
    def export_findings(self, format: str = 'dict') -> List[Dict]:
        if format == 'dict':
            return self.ssrf_findings.copy()
        elif format == 'json':
            import json
            return json.dumps(self.ssrf_findings, indent=2, default=str)
        
        return self.ssrf_findings.copy()
    
    def clear_findings(self):
        self.ssrf_findings.clear()
        self.correlations.clear()
        self.payload_evidence.clear()
        self._finding_index.clear()
