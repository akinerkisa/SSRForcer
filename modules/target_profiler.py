from __future__ import annotations

from typing import Any, Dict, List


class TargetProfiler:
    def profile(self, baseline_responses: List[Dict[str, Any]], early_attempts: List[Dict[str, Any]]) -> Dict[str, Any]:
        pool = [r for r in (baseline_responses + early_attempts) if isinstance(r, dict)]
        servers = [((r.get("headers") or {}).get("Server") or "").lower() for r in pool]
        via = [((r.get("headers") or {}).get("Via") or "").lower() for r in pool]
        tech_hints = [((r.get("headers") or {}).get("X-Powered-By") or "").lower() for r in pool]
        contents = [str(r.get("content") or "").lower() for r in pool[:20]]
        payload_infos = [r.get("payload_info") or {} for r in early_attempts if isinstance(r, dict)]

        server_type = "unknown"
        if any("nginx" in s for s in servers):
            server_type = "nginx"
        elif any("apache" in s for s in servers):
            server_type = "apache"
        elif any("iis" in s for s in servers):
            server_type = "iis"

        tech_stack = "unknown"
        corpus = " ".join(tech_hints + contents)
        if "express" in corpus or "node" in corpus:
            tech_stack = "node"
        elif "spring" in corpus or "java" in corpus:
            tech_stack = "java"
        elif "flask" in corpus or "werkzeug" in corpus or "python" in corpus:
            tech_stack = "python"
        elif "php" in corpus:
            tech_stack = "php"

        accepts_protocol_relative = self._supports_feature(
            early_attempts,
            lambda payload: isinstance(payload, str) and payload.startswith("//"),
        ) or any("//" in c and ("invalid url" not in c) for c in contents)
        supports_ipv6 = self._supports_feature(
            early_attempts,
            lambda payload: isinstance(payload, str) and ("[::" in payload or "ffff:" in payload),
        ) or any("[::1]" in c or "ipv6" in c for c in contents)
        normalizes_ports = self._supports_feature(
            early_attempts,
            lambda payload: isinstance(payload, str) and (":80" in payload or ":443" in payload),
        ) or any(":80" in c or ":443" in c for c in contents)
        observed_protocols = sorted({pi.get("protocol") for pi in payload_infos if pi.get("protocol")})

        redirect_count = sum(1 for r in pool if (r.get("status_code") or 0) in {301, 302, 307, 308})
        timeout_samples = [float(r.get("response_time") or 0.0) for r in pool if r.get("response_time") is not None]
        avg_timeout = round(sum(timeout_samples) / len(timeout_samples), 4) if timeout_samples else 0.0

        return {
            "server_type": server_type,
            "tech_stack": tech_stack,
            "url_parser_behavior": {
                "accepts_protocol_relative": accepts_protocol_relative,
                "supports_ipv6": supports_ipv6,
                "normalizes_ports": normalizes_ports,
            },
            "redirect_behavior": {"redirect_count": redirect_count, "has_redirects": redirect_count > 0},
            "timeout_profile": {"avg_response_time": avg_timeout, "slow_target": avg_timeout > 2.0},
            "proxy_indicators": {"via_headers": [v for v in via if v][:3], "has_internal_proxy_hint": any(via)},
            "observed_protocols": observed_protocols,
        }

    def _supports_feature(self, attempts: List[Dict[str, Any]], predicate) -> bool:
        matching = []
        for attempt in attempts:
            payload = ((attempt.get("payload_info") or {}).get("payload"))
            if predicate(payload):
                matching.append(attempt)
        if not matching:
            return False
        successful = [
            attempt for attempt in matching
            if not attempt.get("error") and (attempt.get("status_code") or 0) < 500
        ]
        return bool(successful)
