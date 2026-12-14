from __future__ import annotations

from typing import Any, Dict, List, Optional
import json
import re


class FlowEngine:
    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.flow_insight = {"critical_steps": [], "variable_dependencies": {}}

    async def run(self, flow_config: Dict[str, Any], initial_vars: Optional[Dict[str, Any]] = None) -> List[Dict]:
        vars_map = dict(initial_vars or {})
        flow_results: List[Dict] = []
        steps = flow_config.get("steps", [])
        variable_dependencies: Dict[str, List[str]] = {}

        for step in steps:
            if not self._should_run_step(step, vars_map):
                continue
            method = (step.get("method") or "GET").upper()
            url_tpl = step.get("url", "")
            headers_tpl = step.get("headers", {}) or {}
            data_tpl = step.get("data", {}) or {}
            json_tpl = step.get("json", None)
            params_tpl = step.get("params", {}) or {}
            cookies_tpl = step.get("cookies", {}) or {}
            retry_count = int(step.get("retry", 0) or 0)
            session_name = step.get("session")

            def render_val(v):
                if isinstance(v, str):
                    for k, val in vars_map.items():
                        marker = f"{{{{{k}}}}}"
                        if marker in v:
                            variable_dependencies.setdefault(k, []).append(step.get("name", "unnamed"))
                            v = v.replace(marker, str(val))
                return v

            url = render_val(url_tpl)
            headers = {k: render_val(v) for k, v in headers_tpl.items()}
            data = {k: render_val(v) for k, v in data_tpl.items()} if data_tpl else None
            params = {k: render_val(v) for k, v in params_tpl.items()} if params_tpl else None
            cookies = {k: render_val(v) for k, v in cookies_tpl.items()} if cookies_tpl else None
            json_data = None
            if json_tpl is not None:
                if isinstance(json_tpl, dict):
                    json_data = {k: render_val(v) for k, v in json_tpl.items()}
                else:
                    json_data = render_val(json_tpl)

            result = None
            attempt_no = 0
            while True:
                attempt_no += 1
                result = await self.request_engine.send_request(
                    url=url,
                    method=method,
                    params=params,
                    data=data,
                    json_data=json_data if isinstance(json_data, dict) else None,
                    headers=headers,
                    cookies=cookies,
                    session_name=session_name,
                    allow_redirects=bool(step.get("allow_redirects", False)),
                    payload_info={
                        "category": "flow_step",
                        "step": step.get("name", "unnamed"),
                        "injection_point": "flow",
                        "flow_attempt": attempt_no,
                        "session_id": session_name or "default-flow",
                    },
                )
                if self._matches_assertions(step, result):
                    break
                if attempt_no > retry_count:
                    sname = step.get("name", "unnamed")
                    if sname not in self.flow_insight["critical_steps"]:
                        self.flow_insight["critical_steps"].append(sname)
                    break
            flow_results.append(result)

            if result.get("status_code") in {500, 502, 503, 504} or result.get("error"):
                sname = step.get("name", "unnamed")
                if sname not in self.flow_insight["critical_steps"]:
                    self.flow_insight["critical_steps"].append(sname)

            content = result.get("content") or ""
            csrf = self.request_engine.extract_csrf_token(content)
            if csrf:
                vars_map["csrf_token"] = csrf

            extractors = step.get("extract", {}) or {}
            if extractors and content:
                parsed_json = None
                try:
                    parsed_json = json.loads(content)
                except Exception:
                    parsed_json = None

                for var_name, spec in extractors.items():
                    if isinstance(spec, dict):
                        path = spec.get("json_path")
                        regex = spec.get("regex")
                    else:
                        path = None
                        regex = str(spec)

                    if path and parsed_json is not None:
                        val = self.request_engine._extract_by_path(parsed_json, path)
                        if val is not None:
                            vars_map[var_name] = val
                            continue

                    if regex:
                        m = re.search(regex, content, re.IGNORECASE | re.MULTILINE)
                        if m:
                            vars_map[var_name] = m.group(1) if m.groups() else m.group(0)

            set_vars = step.get("set_vars", {}) or {}
            for key, value in set_vars.items():
                vars_map[key] = render_val(value)

        self.flow_insight["variable_dependencies"] = variable_dependencies
        return flow_results

    def _should_run_step(self, step: Dict[str, Any], vars_map: Dict[str, Any]) -> bool:
        condition = step.get("when")
        if not condition:
            return True
        if isinstance(condition, str):
            return bool(vars_map.get(condition))
        if isinstance(condition, dict):
            for key, expected in condition.items():
                if vars_map.get(key) != expected:
                    return False
        return True

    def _matches_assertions(self, step: Dict[str, Any], result: Dict[str, Any]) -> bool:
        assertions = step.get("assert") or {}
        if not assertions:
            return True
        status_ok = True
        contains_ok = True
        error_absent = True
        expected_status = assertions.get("status")
        if expected_status is not None:
            if isinstance(expected_status, list):
                status_ok = result.get("status_code") in expected_status
            else:
                status_ok = result.get("status_code") == expected_status
        contains = assertions.get("contains")
        if contains:
            content = result.get("content") or ""
            contains_ok = all(str(item) in content for item in (contains if isinstance(contains, list) else [contains]))
        if assertions.get("no_error"):
            error_absent = not result.get("error")
        return status_ok and contains_ok and error_absent
