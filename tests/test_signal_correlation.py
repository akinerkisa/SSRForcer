import unittest
import asyncio

from modules.oob_monitor import OOBMonitor
from modules.payload_generator import PayloadGenerator
from modules.result_correlator import ResultCorrelator
from modules.response_analyzer import ResponseAnalyzer
from modules.interactsh_client import InteractshClient
from modules.target_profiler import TargetProfiler


class SignalCorrelationTests(unittest.TestCase):
    def test_payload_id_uniqueness(self):
        gen = PayloadGenerator(oob_domain="oob.test")
        payloads = gen.generate_for_param(
            param_name="url",
            param_value="http://example.com",
            unique_id="sess12345",
            protocols=["http"],
        )
        payload_ids = [p.get("payload_id") for p in payloads]
        self.assertEqual(len(payload_ids), len(set(payload_ids)))
        for p in payloads:
            self.assertTrue(p.get("session_id"))
            self.assertTrue(p.get("variant_id"))
            self.assertTrue(p.get("injection_point"))

    def test_oob_correlation_and_dedup(self):
        monitor = OOBMonitor(oob_domain="oob.test", port=8080)
        payload_id = "payabc123"
        monitor.register_payload_fingerprint(payload_id, {"param_name": "url"})
        monitor.register_callback(
            payload_id,
            "http",
            {
                "session_id": "sess001",
                "method": "GET",
                "path": "payabc123/callback",
                "headers": {},
                "query_params": {},
            },
        )
        monitor.register_callback(
            payload_id,
            "http",
            {
                "session_id": "sess001",
                "method": "GET",
                "path": "payabc123/callback",
                "headers": {},
                "query_params": {},
            },
        )
        events = monitor.get_oob_events(payload_id)
        stats = monitor.get_payload_stats(payload_id)
        self.assertEqual(len(events), 1)
        self.assertEqual(stats.get("event_count"), 1)

    def test_finding_aggregation(self):
        correlator = ResultCorrelator()
        monitor = OOBMonitor(oob_domain="oob.test", port=8080)
        payload_id_1 = "pid111111"
        payload_id_2 = "pid222222"

        monitor.register_callback(payload_id_1, "http", {"session_id": "s1", "method": "GET", "path": "pid111111", "headers": {}, "query_params": {}})
        analyses = [
            {
                "is_ssrf": True,
                "confidence": "high",
                "signals": [{"name": "oob_callback", "score": 100}],
                "response": {
                    "url": "http://target/a?url=x",
                    "payload_info": {
                        "base_url": "http://target/a",
                        "param_name": "url",
                        "payload_id": payload_id_1,
                        "payload": "http://pid111111.s1.oob.test/pid111111?v=v1",
                        "category": "external_callback",
                    },
                },
            },
            {
                "is_ssrf": True,
                "confidence": "medium",
                "signals": [{"name": "timing_anomaly", "score": 20}],
                "response": {
                    "url": "http://target/a?url=y",
                    "payload_info": {
                        "base_url": "http://target/a",
                        "param_name": "url",
                        "payload_id": payload_id_2,
                        "payload": "http://pid222222.s1.oob.test/pid222222?v=v2",
                        "category": "external_callback",
                    },
                },
            },
        ]

        correlator.correlate_with_oob(analyses, monitor)
        correlator.correlate_response_patterns(analyses)
        findings = correlator.export_findings()
        self.assertEqual(len(findings), 1)
        confirmed = [f for f in findings if f.get("type") == "confirmed_ssrf"]
        self.assertEqual(len(confirmed), 1)

    def test_baseline_no_diff_suppresses_false_positive(self):
        analyzer = ResponseAnalyzer()
        baseline = {
            "status_code": 200,
            "response_time": 0.10,
            "response_size": 120,
            "content": "ok",
        }
        fuzzed = {
            "status_code": 200,
            "response_time": 0.11,
            "response_size": 120,
            "content": "ok",
            "payload_info": {"payload_id": "pid123", "param_name": "url"},
        }
        analysis = analyzer.analyze_response(fuzzed, oob_monitor=None, baseline_response=baseline)
        self.assertFalse(analysis.get("is_ssrf"))
        self.assertEqual(analysis.get("confidence"), "low")

    def test_url_param_includes_cloud_and_internal_payloads(self):
        gen = PayloadGenerator(oob_domain="oob.test")
        payloads = gen.generate_for_param(
            param_name="url",
            param_value="http://example.com",
            unique_id="sessxyz1234",
            protocols=["http"],
            param_context={"sink_hint": "full_url"},
        )
        cats = {p.get("category") for p in payloads}
        self.assertIn("internal_ip", cats)
        self.assertIn("cloud_metadata", cats)

    def test_hostname_sink_rewrites_payloads_to_hosts(self):
        gen = PayloadGenerator(oob_domain="oob.test")
        payloads = gen.generate_for_param(
            param_name="host",
            param_value="backend.local",
            unique_id="sesshost123",
            protocols=["http"],
            param_context={"sink_hint": "hostname_only"},
        )
        self.assertTrue(payloads)
        self.assertTrue(all("://" not in p["payload"] for p in payloads[:10]))

    def test_oob_event_links_attempt_and_temporal_fields(self):
        monitor = OOBMonitor(oob_domain="oob.test", port=8080)
        payload_id = "abc123def456"
        monitor.register_attempt(payload_id=payload_id, attempt_id="att001", request_sent_at=1000.0, session_id="sess1")
        monitor.register_callback(
            payload_id,
            "http",
            {
                "session_id": "sess1",
                "method": "GET",
                "path": f"{payload_id}/callback",
                "headers": {},
                "query_params": {},
                "timestamp": "1970-01-01T00:16:41",
            },
        )
        events = monitor.get_oob_events(payload_id)
        self.assertEqual(len(events), 1)
        raw = events[0].get("raw_request", {})
        self.assertEqual(raw.get("attempt_id"), "att001")
        self.assertIsNotNone(raw.get("delta_ms"))

    def test_interactsh_normalization_preserves_provider_shape(self):
        client = InteractshClient.__new__(InteractshClient)
        normalized = client.normalize_callback(
            "abc123",
            {
                "type": "dns",
                "timestamp": "2026-03-21T00:00:00",
                "source": "interactsh",
                "raw_data": {"protocol": "dns", "full-id": "abc123"},
            },
        )
        self.assertEqual(normalized["payload_id"], "abc123")
        self.assertEqual(normalized["provider"], "interactsh")

    def test_analysis_and_finding_carry_request_ids(self):
        analyzer = ResponseAnalyzer()
        response = {
            "url": "http://target/x",
            "status_code": 500,
            "content": "could not connect to 127.0.0.1",
            "payload_info": {
                "payload_id": "pid_trace_1",
                "param_name": "url",
                "base_url": "http://target/x",
                "request_id": "reqAAA111",
                "attempt_id": "attBBB222",
                "payload": "http://127.0.0.1/",
            },
        }
        a = analyzer.analyze_response(response, oob_monitor=None, baseline_response=None)
        self.assertEqual(a.get("request_id"), "reqAAA111")
        self.assertEqual(a.get("attempt_id"), "attBBB222")
        for s in a.get("signals", []):
            self.assertEqual(s.get("request_id"), "reqAAA111")
            self.assertEqual(s.get("attempt_id"), "attBBB222")

        correlator = ResultCorrelator()
        findings = correlator.correlate_response_patterns([a])
        self.assertTrue(findings)
        ev = findings[0]["evidence"]
        self.assertIn("reqAAA111", ev.get("request_ids", []))
        self.assertIn("attBBB222", ev.get("attempt_ids", []))

    def test_header_fingerprint_detects_proxy_hint(self):
        analyzer = ResponseAnalyzer()
        response = {
            "headers": {
                "Server": "nginx",
                "Via": "proxy-1",
                "X-Forwarded-For": "127.0.0.1",
            }
        }
        fp = analyzer.header_fingerprint(response)
        self.assertTrue(fp["internal_proxy_hint"])
        self.assertEqual(fp["interesting"]["Server"], "nginx")

    def test_dns_callback_produces_oob_event(self):
        monitor = OOBMonitor(oob_domain="oob.test", port=8080)
        monitor.register_callback(
            "dns12345",
            "dns",
            {
                "session_id": "sess-dns",
                "method": "DNS",
                "path": "dns12345",
                "headers": {},
                "query_params": {},
                "provider": "interactsh",
            },
        )
        self.assertTrue(monitor.has_callback("dns12345"))
        self.assertEqual(monitor.get_payload_stats("dns12345")["event_count"], 1)

    def test_dns_feed_ingestion_maps_subdomain_identity(self):
        monitor = OOBMonitor(oob_domain="oob.test", port=8080)
        monitor.queue_dns_event({"query": "dnsabc123.sessxyz.oob.test", "provider": "local_dns"})
        asyncio.run(monitor.monitor_dns({"dnsabc123"}, check_interval=0.01, max_wait=1))
        self.assertTrue(monitor.check_dns_callback("dnsabc123"))

    def test_wait_for_callbacks_returns_after_growth(self):
        async def runner():
            monitor = OOBMonitor(oob_domain="oob.test", port=8080)

            async def delayed_register():
                await asyncio.sleep(0.1)
                monitor.register_callback(
                    "abc12345",
                    "http",
                    {"session_id": "sess", "method": "GET", "path": "abc12345", "headers": {}, "query_params": {}},
                )

            task = asyncio.create_task(delayed_register())
            wait_result = await monitor.wait_for_callbacks(["abc12345"], max_wait=1.0, poll_interval=0.05, quiet_window=0.1)
            await task
            return wait_result

        result = asyncio.run(runner())
        self.assertGreaterEqual(result["event_count"], 1)

    def test_target_profiler_uses_attempt_behavior(self):
        profiler = TargetProfiler()
        profile = profiler.profile(
            baseline_responses=[{"headers": {"Server": "nginx"}, "content": "", "response_time": 0.2, "status_code": 200}],
            early_attempts=[
                {"payload_info": {"payload": "//example.com", "protocol": "http"}, "status_code": 200, "response_time": 0.3},
                {"payload_info": {"payload": "http://[::1]/", "protocol": "http"}, "status_code": 200, "response_time": 0.4},
            ],
        )
        self.assertTrue(profile["url_parser_behavior"]["accepts_protocol_relative"])
        self.assertTrue(profile["url_parser_behavior"]["supports_ipv6"])


if __name__ == "__main__":
    unittest.main()
