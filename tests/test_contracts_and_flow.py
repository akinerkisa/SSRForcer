import unittest

from modules.flow_engine import FlowEngine
from modules.injection_contract import resolve_injection_point
from modules.parameter_extractor import ParameterExtractor
from modules.report_builder import ReportBuilder
from modules.request_engine import RequestEngine
from modules.explainability import ExplainabilityLayer
from main import SSRForcer


class DummyRequestEngine:
    def __init__(self):
        self.sent = []
        self.failures_before_success = 0

    async def send_request(self, **kwargs):
        self.sent.append(kwargs)
        if self.failures_before_success > 0:
            self.failures_before_success -= 1
            return {
                "url": kwargs["url"],
                "method": kwargs["method"],
                "payload_info": kwargs.get("payload_info", {}),
                "status_code": 500,
                "response_time": 0.01,
                "response_size": 0,
                "headers": {"Content-Type": "text/html"},
                "content": "retry-me",
                "error": "boom",
                "timestamp": 1.0,
            }
        return {
            "url": kwargs["url"],
            "method": kwargs["method"],
            "payload_info": kwargs.get("payload_info", {}),
            "status_code": 200,
            "response_time": 0.01,
            "response_size": 12,
            "headers": {"Content-Type": "text/html"},
            "content": '<input name="csrf_token" value="abc123">',
            "error": None,
            "timestamp": 1.0,
        }

    def extract_csrf_token(self, content):
        return "abc123" if "csrf_token" in content else None

    def _extract_by_path(self, obj, path):
        return None


class ContractAndFlowTests(unittest.IsolatedAsyncioTestCase):
    async def test_payload_budget_prioritizes_oob_callbacks_when_enabled(self):
        s = SSRForcer(enable_oob_requests=True, max_requests_per_param=2)
        payloads = [
            {"category": "whitelist_bypass", "protocol": "http", "payload": "a"},
            {"category": "external_callback", "protocol": "http", "payload": "b"},
            {"category": "internal_ip", "protocol": "http", "payload": "c"},
        ]
        selected = s._apply_payload_budget(payloads)
        self.assertEqual(len(selected), 2)
        self.assertEqual(selected[0]["category"], "external_callback")

    async def test_flow_engine_collects_dependencies(self):
        engine = DummyRequestEngine()
        flow = FlowEngine(engine)
        results = await flow.run(
            {
                "steps": [
                    {"name": "load", "method": "GET", "url": "http://example/login"},
                    {"name": "submit", "method": "POST", "url": "http://example/login", "data": {"csrf": "{{csrf_token}}"}},
                ]
            }
        )
        self.assertEqual(len(results), 2)
        self.assertIn("csrf_token", flow.flow_insight["variable_dependencies"])

    async def test_flow_engine_retries_and_uses_named_session(self):
        engine = DummyRequestEngine()
        engine.failures_before_success = 1
        flow = FlowEngine(engine)
        results = await flow.run(
            {
                "steps": [
                    {
                        "name": "login",
                        "method": "POST",
                        "url": "http://example/login",
                        "session": "admin",
                        "retry": 1,
                        "assert": {"status": 200, "no_error": True},
                    }
                ]
            }
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(len(engine.sent), 2)
        self.assertEqual(engine.sent[0]["session_name"], "admin")

    async def test_report_builder_adds_schema_version(self):
        builder = ReportBuilder()
        out = builder.build([], {"total_findings": 0}, [], [], {}, {}, {}, {"nodes": [], "edges": []}, {})
        self.assertEqual(out["schema_version"], "2.0")
        self.assertIn("legacy_findings", out)

    async def test_report_builder_compact_strips_analysis_content(self):
        builder = ReportBuilder()
        out = builder.build(
            [],
            {"total_findings": 0},
            [{"response": {"content": "secret", "status_code": 200}}],
            [],
            {},
            {},
            {},
            {"nodes": [], "edges": []},
            {},
            report_mode="compact",
        )
        self.assertEqual(out["report_mode"], "compact")
        self.assertIsNone(out["analyses"][0]["response"]["content"])

    async def test_injection_contract_supports_extended_types(self):
        contract = resolve_injection_point("js_endpoint")
        self.assertTrue(contract.supported)
        self.assertEqual(contract.executor_type, "resource")
        self.assertEqual(resolve_injection_point("graphql").executor_type, "graphql")

    async def test_parameter_extractor_marks_execution_state(self):
        extractor = ParameterExtractor()
        params = extractor.extract_all("http://example.test/proxy?url=http://foo")
        header_params = [p for p in params if p.get("type") == "header"]
        self.assertTrue(header_params)
        self.assertTrue(all(p.get("discovery_state") == "executable" for p in header_params))
        self.assertTrue(all(p.get("sink_hint") for p in header_params))

    async def test_request_engine_path_strategy_builds_replaced_url(self):
        engine = RequestEngine()

        async def fake_send_request(**kwargs):
            return {"url": kwargs["url"], "payload_info": kwargs["payload_info"]}

        engine.send_request = fake_send_request
        results = await engine.fuzz_parameter(
            "http://example.test/api/item/123",
            {"name": "123", "type": "path", "url": "http://example.test/api/item/123"},
            [{"payload": "http://oob.test/x", "payload_id": "pid1"}],
            methods=["GET"],
        )
        self.assertIn("http%3A%2F%2Foob.test%2Fx", results[0]["url"])

    async def test_request_engine_header_strategy_injects_header(self):
        engine = RequestEngine()

        async def fake_send_request(**kwargs):
            return {"url": kwargs["url"], "headers": kwargs.get("headers", {}), "payload_info": kwargs["payload_info"]}

        engine.send_request = fake_send_request
        results = await engine.fuzz_parameter(
            "http://example.test/proxy",
            {"name": "X-Forwarded-Host", "type": "header", "url": "http://example.test/proxy", "header_name": "X-Forwarded-Host"},
            [{"payload": "internal.test", "payload_id": "pid2"}],
            methods=["GET"],
        )
        self.assertEqual(results[0]["headers"]["X-Forwarded-Host"], "internal.test")

    async def test_request_engine_cookie_strategy_injects_cookie(self):
        engine = RequestEngine()

        async def fake_send_request(**kwargs):
            return {"url": kwargs["url"], "cookies": kwargs.get("cookies", {}), "payload_info": kwargs["payload_info"]}

        engine.send_request = fake_send_request
        results = await engine.fuzz_parameter(
            "http://example.test/proxy",
            {"name": "redirect", "type": "cookie", "url": "http://example.test/proxy", "cookie_name": "redirect"},
            [{"payload": "internal.test", "payload_id": "pid3"}],
            methods=["GET"],
        )
        self.assertEqual(results[0]["cookies"]["redirect"], "internal.test")

    async def test_request_engine_graphql_strategy_builds_variables(self):
        engine = RequestEngine()

        async def fake_send_request(**kwargs):
            return {"url": kwargs["url"], "json": kwargs.get("json_data", {}), "payload_info": kwargs["payload_info"]}

        engine.send_request = fake_send_request
        results = await engine.fuzz_parameter(
            "http://example.test/graphql",
            {"name": "imageUrl", "type": "graphql", "url": "http://example.test/graphql", "template": {"query": "query Q($imageUrl: String!){fetch(url:$imageUrl)}"}},
            [{"payload": "http://oob.test/x", "payload_id": "pid4"}],
            methods=["POST"],
        )
        self.assertEqual(results[0]["json"]["variables"]["imageUrl"], "http://oob.test/x")

    async def test_explainability_enriches_finding(self):
        layer = ExplainabilityLayer()
        finding = layer.enrich_finding(
            {
                "type": "confirmed_ssrf",
                "ssrf_capabilities": ["external_callback", "internal_network"],
                "evidence": {"oob_events": [{"event_id": "evt1"}], "response_signals": []},
            }
        )
        self.assertEqual(finding["explanation"]["dominant_evidence"], "oob_events")
        self.assertTrue(finding["recommended_next_steps"])


if __name__ == "__main__":
    unittest.main()
