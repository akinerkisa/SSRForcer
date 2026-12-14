import asyncio
import time
import json
import re
import uuid
import hashlib
from typing import List, Dict, Optional, Callable, Any, Iterable
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs, urljoin, quote
import aiohttp
from utils.config import Config
from utils.logger import setup_logger
from modules.injection_contract import resolve_injection_point
from modules.flow_engine import FlowEngine

logger = setup_logger()


class RequestEngine:
    
    def __init__(self, max_concurrent: int = None, timeout: int = None, rate_limit: float = None, scan_context=None, oob_monitor=None, allowed_hosts: Optional[Iterable[str]] = None):
        # allowed_hosts=None -> kapsam kisiti yok (kutuphane kullanimi); main.py her zaman verir.
        # Girdiler: "host" (her port) veya "host:port". Bos kume -> hicbir sey kapsamda degil.
        self.allowed_hosts = None
        self.allowed_origins = set()
        if allowed_hosts is not None:
            self.allowed_hosts = set()
            for entry in allowed_hosts:
                host, _, port = str(entry).lower().rpartition(":")
                if host and port.isdigit():
                    self.allowed_origins.add((host, int(port)))
                else:
                    self.allowed_hosts.add(str(entry).lower())
        self.max_concurrent = max_concurrent or Config.MAX_CONCURRENT_REQUESTS
        self.timeout = timeout or Config.REQUEST_TIMEOUT
        self.rate_limit = rate_limit or Config.RATE_LIMIT_DELAY
        self.results: List[Dict] = []
        self.session: Optional[aiohttp.ClientSession] = None
        self.semaphore = asyncio.Semaphore(self.max_concurrent)
        self.scan_context = scan_context
        self.oob_monitor = oob_monitor
        self.flow_insight = {"critical_steps": [], "variable_dependencies": {}}
        self.batch_size = max(self.max_concurrent * 2, 10)
        self.named_sessions: Dict[str, aiohttp.ClientSession] = {}
    
    def in_scope(self, url: str) -> bool:
        """True when url's host is in the allowed scope (or no scope is set)."""
        if self.allowed_hosts is None:
            return True
        parsed = urlparse(str(url))
        host = (parsed.hostname or "").lower()
        if host in self.allowed_hosts:
            return True
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        return (host, port) in self.allowed_origins

    def _trace_configs(self):
        """Block redirects that leave the allowed scope."""
        async def on_redirect(session, ctx, params):
            h = params.response.headers
            target = str(h.get('Location') or h.get('URI') or '')
            nxt = urljoin(str(params.url), target) if target else ''
            # Hedef cozulemezse fail-closed
            if not nxt or not self.in_scope(nxt):
                raise aiohttp.ClientError(f"out_of_scope redirect blocked: {urlparse(nxt).hostname}")
        tc = aiohttp.TraceConfig()
        tc.on_request_redirect.append(on_redirect)
        return [tc]

    async def __aenter__(self):
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        self.session = aiohttp.ClientSession(
            timeout=timeout,
            headers={'User-Agent': Config.USER_AGENT},
            trace_configs=self._trace_configs(),
        )
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
        for name, session in list(self.named_sessions.items()):
            if not session.closed:
                await session.close()
        self.named_sessions.clear()

    async def get_session(self, session_name: Optional[str] = None) -> aiohttp.ClientSession:
        if not session_name:
            return self.session
        if session_name not in self.named_sessions or self.named_sessions[session_name].closed:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            self.named_sessions[session_name] = aiohttp.ClientSession(
                timeout=timeout,
                headers={'User-Agent': Config.USER_AGENT},
                trace_configs=self._trace_configs(),
            )
        return self.named_sessions[session_name]
    
    async def send_request(
        self,
        url: str,
        method: str = 'GET',
        params: Dict = None,
        data: Dict = None,
        json_data: Dict = None,
        headers: Dict = None,
        payload_info: Dict = None,
        allow_redirects: bool = False,
        cookies: Dict = None,
        session_name: str = None
    ) -> Dict:
        async with self.semaphore:
            if self.rate_limit > 0:
                await asyncio.sleep(self.rate_limit)
            
            start_time = time.time()
            result = {
                'url': url,
                'method': method,
                'payload_info': payload_info,
                'status_code': None,
                'response_time': None,
                'response_size': None,
                'headers': {},
                'content': None,
                'error': None,
                'timestamp': time.time()
            }
            if payload_info is None:
                payload_info = {}
            request_id = payload_info.get("request_id") or uuid.uuid4().hex[:8]
            attempt_id = payload_info.get("attempt_id") or uuid.uuid4().hex[:12]
            payload_info["request_id"] = request_id
            payload_info["attempt_id"] = attempt_id
            result["payload_info"] = payload_info
            result["request_id"] = request_id
            result["attempt_id"] = attempt_id
            if self.oob_monitor:
                pid = payload_info.get("payload_id") or payload_info.get("unique_id")
                if pid:
                    self.oob_monitor.register_attempt(
                        payload_id=pid,
                        attempt_id=attempt_id,
                        request_sent_at=start_time,
                        session_id=payload_info.get("session_id"),
                    )
            logger.debug(
                "[SESSION:%s][PAYLOAD:%s][REQ:%s][FLOW:%s] Sending request to %s",
                payload_info.get("session_id", "-"),
                payload_info.get("payload_id") or payload_info.get("unique_id", "-"),
                request_id,
                payload_info.get("step", "-"),
                url,
            )
            
            if not self.in_scope(url):
                host = urlparse(str(url)).hostname
                logger.warning("Out-of-scope request skipped (host=%s); use --allow-host to permit", host)
                result['error'] = f"out_of_scope: {host}"
                result['response_time'] = 0.0
                self.results.append(result)
                return result

            try:
                request_headers = {'User-Agent': Config.USER_AGENT}
                if headers:
                    request_headers.update(headers)
                active_session = await self.get_session(session_name)
                async with active_session.request(
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    json=json_data,
                    headers=request_headers,
                    allow_redirects=allow_redirects,
                    cookies=cookies,
                ) as response:
                    result['status_code'] = response.status
                    result['headers'] = dict(response.headers)
                    
                    try:
                        content = await response.read()
                        result['response_size'] = len(content)
                        result['content'] = content[:10240].decode('utf-8', errors='ignore')
                    except:
                        pass
                    
                    result['response_time'] = time.time() - start_time
                    
            except asyncio.TimeoutError:
                result['error'] = 'timeout'
                result['response_time'] = time.time() - start_time
            except aiohttp.ClientError as e:
                result['error'] = str(e)
                result['response_time'] = time.time() - start_time
            except Exception as e:
                result['error'] = f"Unexpected error: {str(e)}"
                result['response_time'] = time.time() - start_time
            
            self.results.append(result)
            if self.scan_context:
                self.scan_context.add_attempt_from_response(result)
            return result

    def build_nested_json(self, path: str, value) -> Dict:
        if not path or not isinstance(path, str):
            return {}

        tokens: List = []
        buf = ""
        i = 0
        while i < len(path):
            ch = path[i]
            if ch == '.':
                if buf:
                    tokens.append(buf)
                    buf = ""
                i += 1
                continue
            if ch == '[':
                if buf:
                    tokens.append(buf)
                    buf = ""
                j = path.find(']', i)
                if j == -1:
                    buf = path[i:]
                    break
                idx_str = path[i + 1:j].strip()
                try:
                    tokens.append(int(idx_str))
                except ValueError:
                    tokens.append(idx_str)
                i = j + 1
                continue
            buf += ch
            i += 1
        if buf:
            tokens.append(buf)

        if not tokens:
            return {}

        root: Dict = {}
        cur = root
        for t_i, tok in enumerate(tokens):
            is_last = t_i == len(tokens) - 1
            nxt = tokens[t_i + 1] if not is_last else None

            if isinstance(tok, int):
                if "_root" not in cur or not isinstance(cur.get("_root"), list):
                    cur["_root"] = []
                arr = cur["_root"]
                while len(arr) <= tok:
                    arr.append({})
                if is_last:
                    arr[tok] = value
                else:
                    if not isinstance(arr[tok], (dict, list)):
                        arr[tok] = {} if not isinstance(nxt, int) else []
                    cur = arr[tok] if isinstance(arr[tok], dict) else {"_root": arr[tok]}
                continue

            if is_last:
                cur[tok] = value
                continue

            if isinstance(nxt, int):
                if tok not in cur or not isinstance(cur.get(tok), list):
                    cur[tok] = []
                cur_list = cur[tok]
                cur = {"_root": cur_list}
            else:
                if tok not in cur or not isinstance(cur.get(tok), dict):
                    cur[tok] = {}
                cur = cur[tok]

        return root
    
    def build_url_with_payload(self, base_url: str, param_name: str, payload: str, param_type: str = 'query') -> str:
        parsed = urlparse(base_url)
        
        if param_type == 'query':
            query_dict = parse_qs(parsed.query, keep_blank_values=True)
            query_dict[param_name] = [payload]
            new_query = urlencode(query_dict, doseq=True)
            new_url = urlunparse((
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment
            ))
            return new_url
        
        elif param_type == 'fragment':
            new_url = urlunparse((
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                payload
            ))
            return new_url
        
        return base_url

    def build_path_with_payload(self, base_url: str, original_segment: str, payload: str) -> str:
        parsed = urlparse(base_url)
        segments = parsed.path.split("/")
        replaced = False
        new_segments = []
        for segment in segments:
            if not replaced and segment == original_segment:
                new_segments.append(quote(str(payload), safe=""))
                replaced = True
            else:
                new_segments.append(segment)
        new_path = "/".join(new_segments)
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            new_path,
            parsed.params,
            parsed.query,
            parsed.fragment,
        ))

    def build_fragment_with_payload(self, base_url: str, payload: str) -> str:
        parsed = urlparse(base_url)
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            payload,
        ))

    def derive_resource_target(self, base_url: str, resource_value: str) -> str:
        if not resource_value:
            return base_url
        return urljoin(base_url, resource_value)

    def build_xml_body(self, field_name: str, payload: str, template: Optional[str] = None) -> str:
        if template and f"{{{{{field_name}}}}}" in template:
            return template.replace(f"{{{{{field_name}}}}}", str(payload))
        return f"<request><{field_name}>{payload}</{field_name}></request>"

    def build_graphql_body(self, param_name: str, payload: str, template: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        body = dict(template or {})
        variables = dict(body.get("variables") or {})
        variables[param_name] = payload
        body["variables"] = variables
        if "query" not in body:
            body["query"] = f"query AutoScan(${param_name}: String!) {{ fetch(url: ${param_name}) }}"
        return body

    def build_multipart_form(self, param_name: str, payload: str, template: Optional[Dict[str, Any]] = None) -> aiohttp.FormData:
        form = aiohttp.FormData()
        template = template or {}
        for key, value in (template.get("fields") or {}).items():
            form.add_field(key, str(value))
        form.add_field(param_name, str(payload))
        return form
    
    async def fuzz_parameter(
        self,
        url: str,
        param_info: Dict,
        payloads: List[Dict],
        methods: List[str] = None
    ) -> List[Dict]:
        if methods is None:
            methods = ['GET', 'POST']
        
        param_name = param_info['name']
        param_type = param_info['type']
        results = []
        
        tasks = []
        
        for payload_dict in payloads:
            payload = payload_dict['payload']
            
            for method in methods:
                injection_point = resolve_injection_point(param_type)
                if not injection_point.supported:
                    skipped = {
                        "url": param_info.get("url", url),
                        "method": method,
                        "payload_info": {
                            "param_name": param_name,
                            "param_type": param_type,
                            "payload": payload,
                            "category": payload_dict.get("category"),
                            "payload_id": payload_dict.get("payload_id") or payload_dict.get("unique_id"),
                            "session_id": payload_dict.get("session_id"),
                            "variant_id": payload_dict.get("variant_id"),
                            "injection_point": injection_point.name,
                            "skip_reason": injection_point.reason,
                            "base_url": param_info.get("url", url),
                        },
                        "status_code": None,
                        "response_time": 0.0,
                        "response_size": None,
                        "headers": {},
                        "content": None,
                        "error": f"unsupported_injection_point:{injection_point.reason}",
                        "timestamp": time.time(),
                    }
                    results.append(skipped)
                    continue

                if injection_point.executor_type == 'query':
                    fuzzed_url = self.build_url_with_payload(url, param_name, payload, 'query')
                    task = self.send_request(
                        url=fuzzed_url,
                        method=method,
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': url,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'path':
                    target_url = self.build_path_with_payload(param_info.get("url", url), param_name, payload)
                    task = self.send_request(
                        url=target_url,
                        method="GET",
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': param_info.get("url", url),
                            'injection_point': injection_point.name,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'fragment':
                    target_url = self.build_fragment_with_payload(param_info.get("url", url), payload)
                    task = self.send_request(
                        url=target_url,
                        method="GET",
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': param_info.get("url", url),
                            'injection_point': injection_point.name,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'resource':
                    target_url = self.derive_resource_target(param_info.get("url", url), param_info.get("value", ""))
                    task = self.send_request(
                        url=self.build_url_with_payload(target_url, "url", payload, "query"),
                        method="GET",
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': target_url,
                            'injection_point': injection_point.name,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'header':
                    target_url = param_info.get("url", url)
                    header_name = param_info.get("header_name", param_name or "X-Forwarded-Host")
                    task = self.send_request(
                        url=target_url,
                        method="GET",
                        headers={header_name: payload},
                        payload_info={
                            'param_name': header_name,
                            'param_type': param_type,
                            'base_url': target_url,
                            'injection_point': injection_point.name,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'cookie':
                    target_url = param_info.get("url", url)
                    cookie_name = param_info.get("cookie_name", param_name or "redirect")
                    task = self.send_request(
                        url=target_url,
                        method="GET",
                        cookies={cookie_name: payload},
                        payload_info={
                            'param_name': cookie_name,
                            'param_type': param_type,
                            'base_url': target_url,
                            'injection_point': injection_point.name,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'graphql':
                    target_url = param_info.get('url', url)
                    gql_body = self.build_graphql_body(param_name, payload, template=param_info.get("template"))
                    task = self.send_request(
                        url=target_url,
                        method=param_info.get('method', 'POST'),
                        json_data=gql_body,
                        headers={"Content-Type": "application/json"},
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': target_url,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'xml':
                    target_url = param_info.get('url', url)
                    xml_body = self.build_xml_body(param_name, payload, template=param_info.get("template"))
                    task = self.send_request(
                        url=target_url,
                        method=param_info.get('method', 'POST'),
                        data=xml_body,
                        headers={"Content-Type": "application/xml"},
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': target_url,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                elif injection_point.executor_type == 'multipart':
                    target_url = param_info.get('url', url)
                    multipart_data = self.build_multipart_form(param_name, payload, template=param_info.get("template"))
                    task = self.send_request(
                        url=target_url,
                        method=param_info.get('method', 'POST'),
                        data=multipart_data,
                        payload_info={
                            'param_name': param_name,
                            'param_type': param_type,
                            'base_url': target_url,
                            **payload_dict
                        }
                    )
                    tasks.append(task)
                
                elif injection_point.executor_type in ['form', 'json']:
                    target_url = param_info.get('url', url)  # Form action URL'i varsa onu kullan
                    form_method = param_info.get('method', method)  # Form'un method'unu kullan
                    
                    if form_method in ['POST', 'PUT', 'DELETE', 'PATCH'] or method in ['POST', 'PUT', 'DELETE', 'PATCH']:
                        if injection_point.executor_type == 'json':
                            json_data = self.build_nested_json(param_name, payload) if ('.' in param_name or '[' in param_name) else {param_name: payload}
                            task = self.send_request(
                                url=target_url,
                                method=form_method if form_method in ['POST', 'PUT', 'DELETE', 'PATCH'] else method,
                                json_data=json_data,
                                payload_info={
                                    'param_name': param_name,
                                    'param_type': param_type,
                                    'base_url': target_url,
                                    **payload_dict
                                }
                            )
                        else:
                            form_data = {param_name: payload}
                            task = self.send_request(
                                url=target_url,
                                method=form_method if form_method in ['POST', 'PUT', 'DELETE', 'PATCH'] else method,
                                data=form_data,
                                payload_info={
                                    'param_name': param_name,
                                    'param_type': param_type,
                                    'base_url': target_url,
                                    **payload_dict
                                }
                            )
                        tasks.append(task)
        
        if tasks:
            for idx in range(0, len(tasks), self.batch_size):
                batch = tasks[idx: idx + self.batch_size]
                batch_results = await asyncio.gather(*batch, return_exceptions=True)
                results.extend([r for r in batch_results if not isinstance(r, Exception)])
        
        return results

    def extract_csrf_token(self, content: str) -> Optional[str]:
        if not content:
            return None
        patterns = [
            r'name=["\']csrf(?:_token)?["\']\s+value=["\']([^"\']+)["\']',
            r'"csrfToken"\s*:\s*"([^"]+)"',
            r'"csrf_token"\s*:\s*"([^"]+)"',
            r'meta\s+name=["\']csrf-token["\']\s+content=["\']([^"\']+)["\']',
        ]
        for pattern in patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    def _extract_by_path(self, obj: Any, path: str) -> Any:
        if not path:
            return None
        cur = obj
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur

    async def run_flow(self, flow_config: Dict[str, Any], initial_vars: Optional[Dict[str, Any]] = None) -> List[Dict]:
        flow_engine = FlowEngine(self)
        flow_results = await flow_engine.run(flow_config, initial_vars=initial_vars)
        self.flow_insight = flow_engine.flow_insight
        return flow_results
    
    async def fuzz_multiple_parameters(
        self,
        url: str,
        param_list: List[Dict],
        payload_generator: Callable,
        methods: List[str] = None
    ) -> List[Dict]:
        all_results = []
        
        for param_info in param_list:
            payloads = payload_generator(
                param_info['name'],
                param_info.get('value', ''),
                param_info.get('unique_id')
            )
            
            results = await self.fuzz_parameter(url, param_info, payloads, methods)
            all_results.extend(results)
        
        return all_results
    
    def get_results(self) -> List[Dict]:
        return self.results.copy()
    
    def clear_results(self):
        self.results.clear()
