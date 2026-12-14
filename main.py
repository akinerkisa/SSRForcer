"""
SSRForcer - SSRF Vulnerability Test Tool
Main entry point
"""
import asyncio
import argparse
import json
import sys
import uuid
import importlib.util
import shutil
from pathlib import Path
from urllib.parse import urlparse
from typing import List, Set, Dict, Optional
import aiohttp

from modules.parameter_extractor import ParameterExtractor
from modules.payload_generator import PayloadGenerator
from modules.request_engine import RequestEngine
from modules.oob_monitor import OOBMonitor
from modules.response_analyzer import ResponseAnalyzer
from modules.result_correlator import ResultCorrelator
from modules.scan_context import ScanContext
from modules.adaptive_engine import AdaptiveEngine
from modules.exploit_engine import ExploitEngine
from modules.target_profiler import TargetProfiler
from modules.report_builder import ReportBuilder
from modules.injection_contract import resolve_injection_point
from modules.explainability import ExplainabilityLayer
from utils.logger import setup_logger
from utils.config import Config

logger = setup_logger()


class SSRForcer:
    """Main SSRF test tool class."""
    
    def __init__(
        self,
        oob_domain: str = None,
        oob_port: int = None,
        use_interactsh: bool = False,
        interactsh_path: str = None,
        interactsh_server: str = None,
        enable_exploitation: bool = True,
        enable_oob_requests: bool = True,
        test_methods: List[str] = None,
        oob_wait_time_http: float = 5.0,
        oob_wait_time_interactsh: float = 3.0,
        adaptive: bool = False,
        exploit_depth: str = "low",
        flow_config: Optional[Dict] = None,
        protocols: Optional[List[str]] = None,
        adaptive_profile: str = "balanced",
        max_requests_per_param: int = 80,
        max_adaptive_requests: int = 20,
        report_mode: str = "full",
        allow_hosts: Optional[List[str]] = None,
    ):
        """
        Args:
            oob_domain: OOB callback domain (used when Interactsh is not enabled)
            oob_port: OOB HTTP server port
            use_interactsh: Enable Interactsh integration?
            interactsh_path: Path to interactsh-client.exe
            interactsh_server: Custom interactsh server
        """
        self.enable_oob_requests = enable_oob_requests
        self.use_interactsh = use_interactsh
        self.enable_exploitation = enable_exploitation
        self.adaptive_enabled = adaptive
        self.exploit_depth = exploit_depth
        self.flow_config = flow_config
        self.protocols = protocols or ["http", "file", "gopher", "dict", "ftp"]
        self.adaptive_profile = adaptive_profile
        self.max_requests_per_param = max_requests_per_param
        self.max_adaptive_requests = max_adaptive_requests
        self.report_mode = report_mode
        self.allow_hosts = [h.lower() for h in (allow_hosts or [])]
        self.parameter_extractor = ParameterExtractor()
        self.test_methods = test_methods or ['GET', 'POST', 'PUT', 'DELETE']
        self.oob_wait_time_http = oob_wait_time_http
        self.oob_wait_time_interactsh = oob_wait_time_interactsh
        
        # Create OOB monitor (domain will be filled later if needed)
        self.oob_monitor = None
        if self.enable_oob_requests:
            self.oob_monitor = OOBMonitor(
                oob_domain=oob_domain,
                port=oob_port,
                use_interactsh=use_interactsh,
                interactsh_path=interactsh_path,
                interactsh_server=interactsh_server
            )
        
        # Create payload generator (domain will be updated later if needed)
        self.payload_generator = PayloadGenerator(
            oob_domain=oob_domain,
            enable_oob_payloads=self.enable_oob_requests,
        )
        
        self.response_analyzer = ResponseAnalyzer()
        self.adaptive_engine = AdaptiveEngine()
        self.unique_ids: Set[str] = set()
        self.session_id = self.payload_generator.generate_session_id()
        self.target_profiler = TargetProfiler()
        self.last_target_profile: Dict = {}
        self.report_builder = ReportBuilder()
        self.explainability = ExplainabilityLayer()

    def _apply_payload_budget(self, payloads: List[Dict]) -> List[Dict]:
        """Apply per-parameter payload cap with OOB-first ordering when enabled."""
        if self.last_target_profile:
            payloads = self.adaptive_engine.select_payloads_by_profile(
                payloads,
                self.last_target_profile,
                max_count=40,
            )
        if self.enable_oob_requests:
            payloads = sorted(
                payloads,
                key=lambda p: (
                    0 if p.get("category") == "external_callback" else 1,
                    0 if p.get("protocol") == "http" else 1,
                ),
            )
        return payloads[: self.max_requests_per_param]

    def _build_summary(self, findings: List[Dict], payloads: Dict[str, Dict], attempts: Optional[Dict[str, Dict]] = None, extra: Optional[Dict[str, Dict]] = None) -> Dict:
        confirmed = len([f for f in findings if f.get('type') == 'confirmed_ssrf'])
        potential = len([f for f in findings if f.get('type') == 'potential_ssrf'])
        generic = len([f for f in findings if f.get('type') == 'generic_candidate'])
        by_confidence = {'high': 0, 'medium': 0, 'low': 0}
        by_category: Dict[str, int] = {}
        for finding in findings:
            conf = finding.get('confidence', 'low')
            by_confidence[conf] = by_confidence.get(conf, 0) + 1
            category = finding.get('payload_category', 'unknown')
            by_category[category] = by_category.get(category, 0) + 1
        attempt_count = len(attempts or {})
        payload_count = len(payloads or {})
        oob_wait_ms = 0
        if extra:
            for meta in extra.values():
                oob_wait = (meta or {}).get("oob_wait") or {}
                oob_wait_ms += int(float(oob_wait.get("waited_ms") or 0))
        return {
            'total_findings': len(findings),
            'confirmed_ssrf': confirmed,
            'potential_ssrf': potential,
            'generic_candidate': generic,
            'by_confidence': by_confidence,
            'by_category': by_category,
            'payloads_tracked': payload_count,
            'payload_count': payload_count,
            'attempt_count': attempt_count,
            'request_count': attempt_count,
            'oob_wait_ms': oob_wait_ms,
        }

    def _ctx(self, payload_id: str = "-", request_id: str = "-", flow_step: str = "-") -> str:
        return f"[SESSION:{self.session_id}][PAYLOAD:{payload_id}][REQ:{request_id}][FLOW:{flow_step}]"
    
    async def initialize(self):
        """Start the OOB monitor."""
        if not self.enable_oob_requests or not self.oob_monitor:
            logger.info("OOB requests disabled; skipping OOB monitor start.")
            return

        logger.info("Starting OOB monitor...")
        
        if self.use_interactsh:
            # Start Interactsh
            try:
                payload_domain = await self.oob_monitor.start_interactsh()
                # Update payload generator
                self.payload_generator.oob_domain = self.oob_monitor.get_payload_domain()
                logger.info(f"Interactsh payload domain: {payload_domain}")
            except Exception as e:
                logger.error(f"Failed to start Interactsh: {e}")
                logger.info("Falling back to HTTP callback mode...")
                self.use_interactsh = False
                # OOB monitor da HTTP mode'a geçirilmeli; yoksa server start skip ediliyor.
                self.oob_monitor.use_interactsh = False
                self.oob_monitor.interactsh_client = None
                await self.oob_monitor.start_http_server()
        else:
            # Start HTTP callback server
            await self.oob_monitor.start_http_server()
        
        logger.info("OOB monitor ready")
    
    async def cleanup(self):
        """Cleanup resources."""
        logger.info("Cleaning up...")
        
        if self.oob_monitor:
            if self.use_interactsh:
                await self.oob_monitor.stop_interactsh()
            else:
                await self.oob_monitor.stop_http_server()
    
    def load_urls(self, url_input: str) -> List[str]:
        """
        Load URLs from a file (or a single URL).
        
        Args:
            url_input: URL or a file path containing URLs.
            
        Returns:
            List of URLs.
        """
        urls = []
        
        # File check
        if Path(url_input).exists():
            logger.info(f"Loading URLs from file: {url_input}")
            with open(url_input, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        urls.append(line)
        else:
            # Single URL
            urls.append(url_input)
        
        logger.info(f"Loaded {len(urls)} URL(s)")
        return urls
    
    def _scope_for(self, url: str) -> set:
        """Scan scope: the target's own host plus any --allow-host entries."""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return set(self.allow_hosts)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        # Varsayilan portta http<->https yukseltmesine izin ver; ozel portta yalniz o port.
        ports = {80, 443} if port in (80, 443) else {port}
        return {f"{host}:{p}" for p in ports} | set(self.allow_hosts)

    async def fetch_url_content(self, url: str) -> tuple:
        """
        Fetch URL content (HTML/JSON).
        
        Args:
            url: Target URL
            
        Returns:
            (html_content, json_content) tuple
        """
        html_content = None
        json_content = None

        last_err = None
        for attempt in range(2):
            try:
                timeout = aiohttp.ClientTimeout(total=8)
                scope_guard = RequestEngine(allowed_hosts=self._scope_for(url))
                async with aiohttp.ClientSession(timeout=timeout, trace_configs=scope_guard._trace_configs()) as session:
                    async with session.get(
                        url,
                        headers={
                            'User-Agent': Config.USER_AGENT,
                            'Accept': 'text/html,application/json;q=0.9,*/*;q=0.8'
                        },
                        allow_redirects=True
                    ) as response:
                        content_type = response.headers.get('Content-Type', '').lower()
                        content = await response.text()

                        if 'json' in content_type:
                            json_content = content
                        else:
                            # html ya da bilinmeyen content-type
                            html_content = content

                        return html_content, json_content
            except Exception as e:
                last_err = e
                await asyncio.sleep(1)

        logger.warning(f"Failed to fetch URL content: {url} - {last_err!r}")
        return html_content, json_content
    
    async def test_url(self, url: str, deep: bool = False):
        """
        Test a single URL.
        
        Args:
            url: Target URL
            deep: Perform deep analysis (fetch HTML/JSON content)
            
        Returns:
            List of findings
        """
        logger.info(f"Testing: {url}")
        correlator = ResultCorrelator()
        scan_ctx = ScanContext(target_url=url, metadata={"adaptive": self.adaptive_enabled, "protocols": self.protocols})
        scan_ctx.add_history("start_test", {"deep": deep})
        flow_results = []
        
        # Optionally fetch URL content
        html_content = None
        json_content = None
        if deep:
            html_content, json_content = await self.fetch_url_content(url)
        
        # Extract parameters
        logger.info("Extracting parameters...")
        params = self.parameter_extractor.extract_all(url, html_content, json_content)
        for param in params:
            contract = resolve_injection_point(param.get("type"))
            param["injection_contract"] = {
                "name": contract.name,
                "executor_type": contract.executor_type,
                "supported": contract.supported,
                "reason": contract.reason,
            }
        logger.info(f"Found {len(params)} parameter(s)")
        scan_ctx.add_history("parameters_extracted", {"count": len(params)})
        # Synthetic stockApi fallback: if stockApi form isn't found, guess the PortSwigger-style endpoint.
        has_stockapi = any(p.get('type') == 'form' and p.get('name') == 'stockApi' for p in params)
        if deep and not has_stockapi:
            parsed = urlparse(url)
            if '/product' in parsed.path:
                guessed = f"{parsed.scheme}://{parsed.netloc}/product/stock"
                params.append({
                    'type': 'form',
                    'name': 'stockApi',
                    'value': 'http://stock.weliketoshop.net',
                    'url': guessed,
                    'method': 'POST',
                    'input_type': 'text',
                    'is_potential_ssrf': True
                })
                logger.info(f"stockApi form not found; guessed stock check endpoint: {guessed}")
        
        if not params:
            logger.warning("No parameters found.")
            if self.flow_config:
                try:
                    async with RequestEngine(scan_context=scan_ctx, oob_monitor=self.oob_monitor, allowed_hosts=self._scope_for(url)) as request_engine:
                        self.request_engine = request_engine
                        flow_results = await request_engine.run_flow(
                            self.flow_config,
                            initial_vars={"target_url": url},
                        )
                        scan_ctx.add_history("flow_executed", {"steps": len(flow_results)})
                except Exception as e:
                    logger.warning(f"Flow mode execution failed: {e}")
            return [], [], flow_results, scan_ctx
        
        # Potansiyel SSRF parametrelerini filtrele
        potential_params = [p for p in params if p.get('is_potential_ssrf', False)]
        if not potential_params:
            logger.info("No potential SSRF parameter found; testing all parameters (first 10).")
            potential_params = params[:10]
        
        logger.info(f"{len(potential_params)} parameter(s) will be tested")
        
        # Update payload generator using the OOB monitor's payload domain (only when enabled).
        if self.oob_monitor:
            current_domain = self.oob_monitor.get_payload_domain()
            if current_domain:
                self.payload_generator.oob_domain = current_domain
        
        # Generate and test payloads for each parameter.
        all_results = []
        baseline_map = {}
        
        async with RequestEngine(scan_context=scan_ctx, oob_monitor=self.oob_monitor, allowed_hosts=self._scope_for(url)) as request_engine:
            # Keep the request engine instance (needed for exploitation).
            self.request_engine = request_engine

            if self.flow_config:
                try:
                    flow_results = await request_engine.run_flow(self.flow_config, initial_vars={"target_url": url})
                    scan_ctx.add_history("flow_executed", {"steps": len(flow_results)})
                except Exception as e:
                    logger.warning(f"Flow mode execution failed: {e}")

            for param_info in potential_params:
                param_name = param_info['name']
                param_value = param_info.get('value', '')

                # Baseline request: send the same parameter once with the original value (reduce false positives).
                try:
                    pt = param_info.get('type')
                    target_url = param_info.get('url', url)
                    method = param_info.get('method', 'GET')
                    if pt == 'json':
                        # JSON endpoints typically expect POST/PUT; use POST for baseline to
                        # keep evidence comparison stable.
                        method = 'POST'
                    baseline_samples = []
                    for _ in range(2):
                        if pt == 'query':
                            fuzzed_url = request_engine.build_url_with_payload(url, param_name, param_value, 'query')
                            baseline = await request_engine.send_request(
                                url=fuzzed_url,
                                method='GET',
                                payload_info={
                                    'param_name': param_name,
                                    'param_type': pt,
                                    'category': 'baseline',
                                    'base_url': url
                                }
                            )
                        elif pt == 'json':
                            baseline = await request_engine.send_request(
                                url=target_url,
                                method=method,
                                json_data={param_name: param_value},
                                payload_info={
                                    'param_name': param_name,
                                    'param_type': pt,
                                    'category': 'baseline',
                                    'base_url': target_url
                                }
                            )
                        else:
                            baseline = await request_engine.send_request(
                                url=target_url,
                                method=method,
                                data={param_name: param_value},
                                payload_info={
                                    'param_name': param_name,
                                    'param_type': pt,
                                    'category': 'baseline',
                                    'base_url': target_url
                                }
                            )
                        baseline_samples.append(baseline)
                    baseline_key_url = (baseline_samples[0].get('payload_info') or {}).get('base_url') or target_url
                    baseline_map[(baseline_key_url, param_name, pt)] = baseline_samples
                except Exception as _e:
                    baseline_samples = None


                
                # Per-parameter scan slice id (legacy name preserved).
                unique_id = self.payload_generator.generate_unique_id()
                self.unique_ids.add(unique_id)
                
                # If Interactsh is enabled, get payload from OOB monitor
                if self.oob_monitor and self.oob_monitor.use_interactsh:
                    payloads = self.payload_generator.generate_for_param(
                        param_name,
                        param_value,
                        unique_id=self.session_id,
                        whitelist_domain=None,  # Otomatik tespit edilecek
                        protocols=self.protocols,
                        param_context=param_info,
                    )
                else:
                    # Normal payload generation (whitelist domain auto-detected).
                    param_mode = "hostname_only" if param_info.get("input_type") in {"host", "domain"} else "auto"
                    payloads = self.payload_generator.generate_for_param(
                        param_name,
                        param_value,
                        unique_id=self.session_id,
                        whitelist_domain=None,  # param_value'den otomatik tespit
                        protocols=self.protocols,
                        param_mode=param_mode,
                        param_context=param_info,
                    )

                for p in payloads:
                    pid = p.get("payload_id") or p.get("unique_id")
                    if self.oob_monitor:
                        self.oob_monitor.register_payload_fingerprint(
                            pid,
                            {
                                "param_name": param_name,
                                "param_type": param_info.get("type"),
                                "url": param_info.get("url", url),
                                "payload_id": pid,
                                "session_id": p.get("session_id", self.session_id),
                                "variant_id": p.get("variant_id"),
                                "injection_point": p.get("injection_point"),
                                "callback_fingerprint": p.get("callback_fingerprint"),
                            },
                        )
                    scan_ctx.register_payload({**p, "param_name": param_name})
                
                logger.info(f"Testing {len(payloads)} payload(s) for parameter '{param_name}'...")
                for p in payloads:
                    pid = p.get("payload_id") or p.get("unique_id")
                    if pid:
                        scan_ctx.add_graph_node("payload", {"id": pid, "category": p.get("category")})
                
                # Fuzzing yap
                payloads = self._apply_payload_budget(payloads)
                results = await request_engine.fuzz_parameter(
                    url,
                    param_info,
                    payloads,
                    methods=self.test_methods
                )

                if self.adaptive_enabled:
                    quick_analyses = self.response_analyzer.analyze_batch(results, self.oob_monitor, baseline_map=baseline_map)
                    adaptive_inputs = self.adaptive_engine.build_adaptive_inputs(quick_analyses)
                    base_param_type = self.adaptive_engine.infer_param_type(str(param_value))
                    decisions = self.adaptive_engine.mutate_payloads(
                        payloads,
                        quick_analyses,
                        base_param_type,
                        unique_id=self.session_id,
                        profile=self.adaptive_profile,
                    )
                    high_signal_payload_ids = {a.payload_id for a in adaptive_inputs if a.signal_score >= 30.0 or a.success}
                    if high_signal_payload_ids:
                        decisions = [d for d in decisions if d.unique_id in {self.session_id, None}]
                    top_n = 8 if self.adaptive_profile == "stealth" else 15 if self.adaptive_profile == "balanced" else 30
                    next_stage = self.adaptive_engine.select_next_stage(decisions, top_n=top_n)
                    if next_stage:
                        next_stage = next_stage[:self.max_adaptive_requests]
                        logger.info(f"Adaptive stage generated {len(next_stage)} payload(s) for '{param_name}'")
                        adaptive_results = await request_engine.fuzz_parameter(
                            url,
                            param_info,
                            next_stage,
                            methods=self.test_methods
                        )
                        results.extend(adaptive_results)

                all_results.extend(results)

            baseline_responses = [sample for group in baseline_map.values() for sample in (group or [])]
            self.last_target_profile = self.target_profiler.profile(baseline_responses, all_results[:20])
            scan_ctx.set_target_profile(self.last_target_profile)
            
            # Analyze responses
            logger.info("Analyzing responses...")
            analyses = self.response_analyzer.analyze_batch(all_results, self.oob_monitor, baseline_map=baseline_map)
            for a in analyses:
                pid = ((a.get("response") or {}).get("payload_info") or {}).get("payload_id") or ((a.get("response") or {}).get("payload_info") or {}).get("unique_id")
                for sig in a.get("signals", []):
                    if pid:
                        scan_ctx.add_payload_signal(pid, sig)
                    scan_ctx.add_graph_node("signal", {"id": f"{pid}:{sig.get('name')}", "name": sig.get("name"), "score": sig.get("score")})
                    if pid:
                        scan_ctx.add_graph_edge("attempt", ((a.get("response") or {}).get("payload_info") or {}).get("attempt_id", ""), "signal", f"{pid}:{sig.get('name')}", "produces")
            
            # Optional debug logging: show the first few SSRF analysis results.
            ssrf_analyses = [a for a in analyses if a.get('is_ssrf')]
            if ssrf_analyses:
                logger.info(f"Found {len(ssrf_analyses)} SSRF analysis result(s)")
                for analysis in ssrf_analyses[:3]:
                    logger.warning(f"SSRF analysis: {analysis.get('confidence')} - {analysis.get('indicators', [])}")
            
            # Wait for callbacks to arrive, then correlate.
            if self.oob_monitor:
                logger.info("Checking OOB callbacks...")
                wait_time = (
                    self.oob_wait_time_interactsh
                    if self.oob_monitor.use_interactsh
                    else self.oob_wait_time_http
                )
                tracked_payload_ids = [
                    ((r.get("payload_info") or {}).get("payload_id") or (r.get("payload_info") or {}).get("unique_id"))
                    for r in all_results
                ]
                oob_wait_result = await self.oob_monitor.wait_for_callbacks(
                    tracked_payload_ids,
                    max_wait=max(wait_time, 1.0),
                    poll_interval=0.5,
                    quiet_window=1.0 if self.oob_monitor.use_interactsh else 0.75,
                )
                oob_wait_result["waited_ms"] = int(float(wait_time) * 1000)
                scan_ctx.metadata["oob_wait"] = oob_wait_result

                # Korelasyon yap (OOB + response-based)
                findings = correlator.correlate_with_oob(analyses, self.oob_monitor)
                findings.extend(correlator.correlate_response_patterns(analyses))
            else:
                logger.info("OOB requests disabled; running response-based correlation only.")
                scan_ctx.metadata["oob_wait"] = {"waited_ms": 0, "disabled": True}
                findings = correlator.correlate_response_patterns(analyses)
            findings = [self.explainability.enrich_finding(finding) for finding in findings]
            for pid, info in correlator.payload_evidence.items():
                for evt in info.get("oob_events", []):
                    scan_ctx.add_payload_oob_event(pid, evt)
            
            # If SSRF findings exist, attempt exploitation (if enabled).
            if findings and self.enable_exploitation:
                logger.info(f"Found {len(findings)} SSRF finding(s); attempting exploitation...")
                exploiter = ExploitEngine(request_engine=request_engine, depth=self.exploit_depth)
                
                for finding in findings:
                    if finding.get('confidence') in ['high', 'medium']:
                        exploit_result = await exploiter.run(finding)
                        finding['exploitation'] = exploit_result
                        
                        if exploit_result.get('success'):
                            logger.warning("*** SSRF EXPLOITED SUCCESSFULLY! ***")
                            logger.warning(f"URL: {finding.get('url')}")
                            logger.warning(f"Parameter: {finding.get('param_name')}")
                            logger.warning(f"Payload: {finding.get('payload')}")
            elif findings and not self.enable_exploitation:
                logger.info("Exploitation disabled (--no-exploit). Detection/reporting only.")
            
            if hasattr(request_engine, "flow_insight"):
                scan_ctx.flow_insight = request_engine.flow_insight
            scan_ctx.set_findings(findings)
            scan_ctx.metadata["payload_evidence"] = correlator.payload_evidence
            return findings, analyses, flow_results, scan_ctx
    
    async def run(
        self,
        urls: List[str],
        deep: bool = False,
        output_file: str = None,
        suite_case_id: str = None,
    ):
        """
        Run the tool against a list of URLs.

        Args:
            urls: Target URL list
            deep: Perform deep analysis (HTML/JSON fetch)
            output_file: Path to write results
        """
        logger.info("=" * 60)
        logger.info("Starting SSRForcer...")
        logger.info("=" * 60)
        
        await self.initialize()
        
        try:
            all_findings = []
            
            all_analyses = []
            all_flow_results = []
            all_attempts: Dict[str, Dict] = {}
            all_payloads: Dict[str, Dict] = {}
            all_graph = {"nodes": [], "edges": []}
            target_profiles = {}
            flow_insights = {}
            findings_by_target = {}
            target_meta = {}
            for url in urls:
                try:
                    findings, analyses, flow_results, scan_ctx = await self.test_url(url, deep=deep)
                    all_findings.extend(findings)
                    all_analyses.extend(analyses)
                    all_attempts.update(scan_ctx.to_attempt_map())
                    all_payloads.update(scan_ctx.metadata.get("payload_evidence") or scan_ctx.payloads)
                    all_graph["nodes"].extend(scan_ctx.graph.get("nodes", []))
                    all_graph["edges"].extend(scan_ctx.graph.get("edges", []))
                    target_profiles[url] = scan_ctx.metadata.get("target_profile", {})
                    flow_insights[url] = scan_ctx.flow_insight
                    findings_by_target[url] = scan_ctx.findings
                    target_meta[url] = {
                        "oob_wait": scan_ctx.metadata.get("oob_wait"),
                        "history_count": len(scan_ctx.history),
                    }
                    if flow_results:
                        all_flow_results.append({
                            "url": url,
                            "steps": flow_results,
                            "step_count": len(flow_results),
                        })
                    
                    # Print findings for the current URL.
                    if findings:
                        logger.warning(f"\n{'='*60}")
                        logger.warning(f"SSRF FINDINGS ({url}):")
                        logger.warning(f"{'='*60}")
                        for finding in findings:
                            logger.warning(f"\n[+] Type: {finding.get('type')}")
                            logger.warning(f"    Confidence: {finding.get('confidence')}")
                            logger.warning(f"    Parameter: {finding.get('param_name')}")
                            logger.warning(f"    Payload: {finding.get('payload')}")
                            if finding.get('callback_info'):
                                logger.warning(f"    Callback: {finding.get('callback_info')}")
                    else:
                        logger.info(f"No SSRF findings: {url}")
                    if flow_results:
                        logger.info(f"Flow mode executed {len(flow_results)} step(s): {url}")
                
                except Exception as e:
                    logger.error(f"Error while testing URL: {url} - {e}")
            
            # Summary
            summary = self._build_summary(all_findings, all_payloads, attempts=all_attempts, extra=target_meta)
            logger.info(f"\n{'='*60}")
            logger.info("SUMMARY:")
            logger.info(f"{'='*60}")
            logger.info(f"Total findings: {summary['total_findings']}")
            logger.info(f"Confirmed SSRF: {summary['confirmed_ssrf']}")
            logger.info(f"Potential SSRF: {summary['potential_ssrf']}")
            logger.info(f"Confidence distribution: {summary['by_confidence']}")
            logger.info(f"Category distribution: {summary['by_category']}")
            
            # Save results
            if output_file:
                output_data = self.report_builder.build(
                    findings=all_findings,
                    summary=summary,
                    analyses=all_analyses,
                    flow=all_flow_results,
                    payloads=all_payloads,
                    attempts=all_attempts,
                    target_profile=target_profiles,
                    graph=all_graph,
                    flow_insight=flow_insights,
                    findings_by_target=findings_by_target,
                    report_mode=self.report_mode,
                    meta={"targets": target_meta},
                )
                
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(output_data, f, indent=2, default=str)
                logger.info(f"\nResults saved: {output_file}")
        
        finally:
            await self.cleanup()

        # Return results to support suite mode / programmatic usage.
        summary = self._build_summary(all_findings, all_payloads, attempts=all_attempts if 'all_attempts' in locals() else None)
        return all_findings, all_analyses, summary


def run_doctor() -> int:
    checks = {
        "requirements.txt": Path("requirements.txt").exists(),
        "interactsh-client.exe": bool(shutil.which("interactsh-client.exe")) if 'shutil' in globals() else False,
        "aiohttp": importlib.util.find_spec("aiohttp") is not None,
        "beautifulsoup4": importlib.util.find_spec("bs4") is not None,
        "dnspython": importlib.util.find_spec("dns") is not None,
    }
    print(json.dumps({"doctor": checks}, indent=2))
    return 0 if all(v for k, v in checks.items() if k != "interactsh-client.exe") else 1


def run_report_summary(report_path: str) -> int:
    path = Path(report_path)
    if not path.exists():
        print(json.dumps({"error": f"report_not_found:{report_path}"}, indent=2))
        return 1
    data = json.loads(path.read_text(encoding="utf-8"))
    summary = data.get("summary") or {}
    summary["report_file"] = str(path)
    print(json.dumps(summary, indent=2))
    return 0


async def main():
    """CLI entrypoint."""
    if len(sys.argv) > 1 and sys.argv[1] in {"doctor", "report-summary", "smoke"}:
        command = sys.argv[1]
        if command == "doctor":
            raise SystemExit(run_doctor())
        if command == "report-summary":
            report_arg = sys.argv[2] if len(sys.argv) > 2 else ""
            raise SystemExit(run_report_summary(report_arg))
        if command == "smoke":
            from scripts.smoke_validation import main as smoke_main
            raise SystemExit(smoke_main())

    parser = argparse.ArgumentParser(
        description='SSRForcer - SSRF Vulnerability Test Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py -u https://example.com/api/endpoint?url=test
  python main.py -l urls.txt
  python main.py -u https://example.com --deep-crawl --output results.json
        """
    )
    
    parser.add_argument(
        '-u', '--url',
        type=str,
        help='Target URL'
    )
    
    parser.add_argument(
        '-l', '--list',
        type=str,
        help='File containing a list of URLs'
    )
    
    parser.add_argument(
        '--deep-crawl',
        action='store_true',
        help='Perform deep analysis (fetch HTML/JSON content)'
    )
    
    parser.add_argument(
        '--oob-domain',
        type=str,
        default=None,
        help='OOB callback domain (default: from config)'
    )
    
    parser.add_argument(
        '--oob-port',
        type=int,
        default=None,
        help='OOB HTTP callback server port (default: 8080)'
    )
    
    parser.add_argument(
        '--use-interactsh',
        action='store_true',
        help='Enable Interactsh (interactsh-client.exe required)'
    )
    
    parser.add_argument(
        '--interactsh-path',
        type=str,
        default=None,
        help='Path to interactsh-client.exe (if None, search in PATH)'
    )
    
    parser.add_argument(
        '--interactsh-server',
        type=str,
        default=None,
        help='Custom interactsh server (if None, public server is used)'
    )

    parser.add_argument(
        '--no-exploit',
        action='store_true',
        help='Disable exploitation step (detection/reporting only)'
    )

    parser.add_argument(
        '--disable-oob',
        action='store_true',
        help='Disable OOB callback monitoring and OOB-focused payloads'
    )
    parser.add_argument(
        '--adaptive',
        action='store_true',
        help='Enable adaptive feedback-driven payload mutation'
    )
    parser.add_argument(
        '--adaptive-profile',
        type=str,
        choices=['stealth', 'balanced', 'aggressive'],
        default='balanced',
        help='Adaptive mutation profile'
    )
    parser.add_argument(
        '--exploit-depth',
        type=str,
        choices=['low', 'medium', 'high'],
        default='low',
        help='Exploitation depth level'
    )
    parser.add_argument(
        '--flow-config',
        type=str,
        default=None,
        help='JSON file for multi-step request flow mode'
    )
    parser.add_argument(
        '--protocols',
        type=str,
        default='http,file,gopher,dict,ftp',
        help='Comma-separated protocol payloads to enable'
    )

    parser.add_argument(
        '--suite',
        action='store_true',
        help='Run the local SSRF test suite (mock harness).'
    )

    parser.add_argument(
        '--suite-output',
        type=str,
        default=None,
        help='Write suite report to a JSON file.'
    )

    parser.add_argument(
        '--suite-harness-port',
        type=int,
        default=9091,
        help='Local harness port.'
    )

    parser.add_argument(
        '--suite-oob-port',
        type=int,
        default=None,
        help='OOB HTTP callback server port (default: config).'
    )
    
    parser.add_argument(
        '-o', '--output',
        type=str,
        help='Output file path to save results'
    )

    parser.add_argument(
        '--report-mode',
        choices=['full', 'compact'],
        default='full',
        help='Report verbosity mode for output JSON'
    )

    parser.add_argument(
        '--allow-host',
        action='append',
        default=[],
        metavar='HOST',
        help='Additional allowed request destination, HOST (any port) or HOST:PORT (repeatable). '
             'By default only the target URL host and port are in scope.'
    )

    parser.add_argument(
        '--max-requests-per-param',
        type=int,
        default=80,
        help='Maximum initial payload count per parameter'
    )

    parser.add_argument(
        '--max-adaptive-requests',
        type=int,
        default=20,
        help='Maximum adaptive stage payload count per parameter'
    )
    
    args = parser.parse_args()
    
    # Validate URL arguments
    if not args.suite and not args.url and not args.list:
        parser.error("Either -u/--url or -l/--list must be provided.")
    
    # Load URLs
    url_input = args.url or args.list
    urls = []
    
    if args.list:
        if not Path(args.list).exists():
            logger.error(f"File not found: {args.list}")
            sys.exit(1)
        with open(args.list, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    urls.append(line)
    else:
        urls.append(args.url)
    
    if args.suite:
        # Import inside the branch to avoid circular imports.
        from modules.suite_runner import run_suite

        suite_result = await run_suite(
            harness_port=args.suite_harness_port,
            oob_port=args.suite_oob_port,
            suite_output=args.suite_output,
        )
        if (suite_result or {}).get("failed_cases", 0) > 0:
            raise SystemExit(2)
        return

    flow_config = None
    if args.flow_config:
        if not Path(args.flow_config).exists():
            logger.error(f"Flow config not found: {args.flow_config}")
            sys.exit(1)
        with open(args.flow_config, "r", encoding="utf-8") as f:
            flow_config = json.load(f)

    protocols = [p.strip().lower() for p in (args.protocols or "").split(",") if p.strip()]

    # Start SSRForcer
    ssrforcer = SSRForcer(
        oob_domain=args.oob_domain,
        oob_port=args.oob_port,
        use_interactsh=args.use_interactsh,
        interactsh_path=args.interactsh_path,
        interactsh_server=args.interactsh_server,
        enable_exploitation=not args.no_exploit,
        enable_oob_requests=not args.disable_oob,
        adaptive=args.adaptive,
        adaptive_profile=args.adaptive_profile,
        exploit_depth=args.exploit_depth,
        flow_config=flow_config,
        protocols=protocols,
        max_requests_per_param=args.max_requests_per_param,
        max_adaptive_requests=args.max_adaptive_requests,
        report_mode=args.report_mode,
        allow_hosts=args.allow_host,
    )
    
    # Run scanner
    await ssrforcer.run(
        urls=urls,
        deep=args.deep_crawl,
        output_file=args.output
    )


def cli():
    asyncio.run(main())


if __name__ == '__main__':
    try:
        cli()
    except KeyboardInterrupt:
        logger.info("\nStopped by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Critical error: {e}")
        sys.exit(1)
