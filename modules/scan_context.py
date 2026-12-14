from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional
import hashlib


@dataclass
class Signal:
    name: str
    score: float
    category: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class PayloadAttempt:
    param_name: str
    payload: str
    category: str
    unique_id: Optional[str] = None
    signal_score: float = 0.0
    response: Dict[str, Any] = field(default_factory=dict)
    analysis: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Attempt:
    attempt_id: str
    payload_id: str
    session_id: str
    target_url: str
    parameter: str
    injection_point: str
    flow_step: Optional[str]
    request_id: str
    request_timestamp: float
    response_timestamp: float
    status_code: Optional[int]
    response_headers: Dict[str, Any] = field(default_factory=dict)
    response_body_hash: str = ""


@dataclass
class OOBEvent:
    unique_id: str
    provider: str
    event: Dict[str, Any]
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class ScanContext:
    target_url: str
    started_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)
    history: List[Dict[str, Any]] = field(default_factory=list)
    payload_attempts: List[PayloadAttempt] = field(default_factory=list)
    signals: List[Signal] = field(default_factory=list)
    oob_events: List[OOBEvent] = field(default_factory=list)
    attempts: List[Attempt] = field(default_factory=list)
    payloads: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    flow_vars: Dict[str, Any] = field(default_factory=dict)
    baselines: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    graph: Dict[str, List[Dict[str, Any]]] = field(default_factory=lambda: {"nodes": [], "edges": []})
    flow_insight: Dict[str, Any] = field(default_factory=lambda: {"critical_steps": [], "variable_dependencies": {}})
    target_profile: Dict[str, Any] = field(default_factory=dict)
    _graph_node_keys: set = field(default_factory=set, repr=False)
    _graph_edge_keys: set = field(default_factory=set, repr=False)

    def add_history(self, step: str, details: Dict[str, Any]) -> None:
        self.history.append(
            {
                "step": step,
                "details": details,
                "timestamp": datetime.utcnow().isoformat(),
            }
        )

    def add_signal(self, name: str, score: float, category: str, details: Optional[Dict[str, Any]] = None) -> None:
        self.signals.append(
            Signal(
                name=name,
                score=score,
                category=category,
                details=details or {},
            )
        )

    def add_attempt(
        self,
        param_name: str,
        payload: str,
        category: str,
        unique_id: Optional[str] = None,
        signal_score: float = 0.0,
        response: Optional[Dict[str, Any]] = None,
        analysis: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.payload_attempts.append(
            PayloadAttempt(
                param_name=param_name,
                payload=payload,
                category=category,
                unique_id=unique_id,
                signal_score=signal_score,
                response=response or {},
                analysis=analysis or {},
            )
        )

    def add_oob_event(self, unique_id: str, provider: str, event: Dict[str, Any]) -> None:
        self.oob_events.append(
            OOBEvent(
                unique_id=unique_id,
                provider=provider,
                event=event,
            )
        )

    def add_attempt_from_response(self, response: Dict[str, Any]) -> Optional[str]:
        payload_info = response.get("payload_info") or {}
        payload_id = payload_info.get("payload_id") or payload_info.get("unique_id")
        if not payload_id:
            return None
        request_ts = float(response.get("timestamp") or 0.0)
        response_ts = request_ts + float(response.get("response_time") or 0.0)
        body = response.get("content") or ""
        body_hash = hashlib.sha1(body.encode("utf-8", errors="ignore")).hexdigest()
        attempt = Attempt(
            attempt_id=payload_info.get("attempt_id", ""),
            payload_id=payload_id,
            session_id=payload_info.get("session_id", "unknown"),
            target_url=response.get("url", self.target_url),
            parameter=payload_info.get("param_name", "unknown"),
            injection_point=payload_info.get("injection_point", payload_info.get("param_type", "unknown")),
            flow_step=payload_info.get("step"),
            request_id=payload_info.get("request_id", ""),
            request_timestamp=request_ts,
            response_timestamp=response_ts,
            status_code=response.get("status_code"),
            response_headers=response.get("headers") or {},
            response_body_hash=body_hash,
        )
        self.attempts.append(attempt)
        self.register_payload(payload_info)
        self.add_graph_node("attempt", {"id": attempt.attempt_id, "payload_id": payload_id, "request_id": attempt.request_id})
        self.add_graph_edge("payload", payload_id, "attempt", attempt.attempt_id, "triggers")
        return attempt.attempt_id

    def register_payload(self, payload_info: Dict[str, Any]) -> None:
        payload_id = payload_info.get("payload_id") or payload_info.get("unique_id")
        if not payload_id:
            return
        slot = self.payloads.setdefault(
            payload_id,
            {
                "payload_id": payload_id,
                "session_id": payload_info.get("session_id"),
                "variant_id": payload_info.get("variant_id"),
                "injection_point": payload_info.get("injection_point"),
                "protocol": payload_info.get("protocol"),
                "category": payload_info.get("category"),
                "payload": payload_info.get("payload"),
                "param_name": payload_info.get("param_name"),
                "signals": [],
                "oob_events": [],
            },
        )
        for key in ("session_id", "variant_id", "injection_point", "protocol", "category", "payload", "param_name"):
            if slot.get(key) is None and payload_info.get(key) is not None:
                slot[key] = payload_info.get(key)

    def add_payload_signal(self, payload_id: str, signal: Dict[str, Any]) -> None:
        if payload_id not in self.payloads:
            self.payloads[payload_id] = {"payload_id": payload_id, "signals": [], "oob_events": []}
        seen = {(s.get("name"), s.get("category")) for s in self.payloads[payload_id].get("signals", [])}
        key = (signal.get("name"), signal.get("category"))
        if key not in seen:
            self.payloads[payload_id].setdefault("signals", []).append(signal)

    def add_payload_oob_event(self, payload_id: str, event: Dict[str, Any]) -> None:
        if payload_id not in self.payloads:
            self.payloads[payload_id] = {"payload_id": payload_id, "signals": [], "oob_events": []}
        known = {e.get("event_id") for e in self.payloads[payload_id].get("oob_events", [])}
        if event.get("event_id") not in known:
            self.payloads[payload_id].setdefault("oob_events", []).append(event)

    def set_target_profile(self, profile: Dict[str, Any]) -> None:
        self.target_profile = profile or {}
        self.metadata["target_profile"] = self.target_profile

    def set_findings(self, findings: List[Dict[str, Any]]) -> None:
        self.findings = list(findings or [])

    def add_graph_node(self, node_type: str, attributes: Dict[str, Any]) -> None:
        node_id = attributes.get("id")
        key = (node_type, node_id)
        if node_id is not None and key in self._graph_node_keys:
            return
        if node_id is not None:
            self._graph_node_keys.add(key)
        self.graph["nodes"].append({"type": node_type, **attributes})

    def add_graph_edge(self, source_type: str, source_id: str, target_type: str, target_id: str, relation: str) -> None:
        key = (source_type, source_id, target_type, target_id, relation)
        if key in self._graph_edge_keys:
            return
        self._graph_edge_keys.add(key)
        self.graph["edges"].append(
            {
                "source_type": source_type,
                "source_id": source_id,
                "target_type": target_type,
                "target_id": target_id,
                "relation": relation,
            }
        )

    def to_attempt_map(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for a in self.attempts:
            out[a.attempt_id] = {
                "attempt_id": a.attempt_id,
                "payload_id": a.payload_id,
                "session_id": a.session_id,
                "target_url": a.target_url,
                "parameter": a.parameter,
                "injection_point": a.injection_point,
                "flow_step": a.flow_step,
                "request_id": a.request_id,
                "request_timestamp": a.request_timestamp,
                "response_timestamp": a.response_timestamp,
                "status_code": a.status_code,
                "response_headers": a.response_headers,
                "response_body_hash": a.response_body_hash,
            }
        return out
