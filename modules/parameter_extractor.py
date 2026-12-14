import re
import json
import base64
from urllib.parse import urlparse, parse_qs, unquote
from typing import List, Dict, Set, Tuple, Any
from bs4 import BeautifulSoup
from utils.config import Config
from utils.logger import setup_logger
from modules.injection_contract import resolve_injection_point

logger = setup_logger()


class ParameterExtractor:
    
    def __init__(self):
        self.ssrf_keywords = Config.SSRF_KEYWORDS
        self.extracted_params = []
    
    def extract_from_url(self, url: str) -> List[Dict]:
        params = []
        parsed = urlparse(url)
        
        query_params = parse_qs(parsed.query, keep_blank_values=True)
        for key, values in query_params.items():
            for value in values:
                param_info = {
                    'type': 'query',
                    'name': key,
                    'value': value,
                    'url': url,
                    'is_potential_ssrf': self._is_potential_ssrf_param(key, value)
                }
                params.append(param_info)
        
        path_segments = parsed.path.split('/')
        for segment in path_segments:
            if segment and self._looks_like_param(segment):
                param_info = {
                    'type': 'path',
                    'name': segment,
                    'value': segment,
                    'url': url,
                    'is_potential_ssrf': False
                }
                params.append(param_info)
        
        return params

    def extract_header_candidates(self, url: str, seed_params: List[Dict]) -> List[Dict]:
        parsed = urlparse(url)
        path_lower = parsed.path.lower()
        should_probe_headers = any(p.get("is_potential_ssrf") for p in seed_params) or any(
            key in path_lower
            for key in ["proxy", "fetch", "redirect", "callback", "webhook", "ssrf", "header"]
        )
        if not should_probe_headers:
            return []

        headers = []
        for header_name in ["X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL", "Referer", "Host"]:
            headers.append(
                {
                    "type": "header",
                    "name": header_name,
                    "header_name": header_name,
                    "value": parsed.netloc,
                    "url": url,
                    "is_potential_ssrf": True,
                }
            )
        return headers

    def extract_cookie_candidates(self, url: str, seed_params: List[Dict]) -> List[Dict]:
        parsed = urlparse(url)
        should_probe = any(p.get("is_potential_ssrf") for p in seed_params)
        if not should_probe:
            return []
        cookies = []
        for cookie_name in ["redirect", "next", "return", "callback", "feed_url"]:
            cookies.append(
                {
                    "type": "cookie",
                    "name": cookie_name,
                    "cookie_name": cookie_name,
                    "value": parsed.netloc,
                    "url": url,
                    "is_potential_ssrf": True,
                }
            )
        return cookies
    
    def extract_from_html(self, html_content: str, base_url: str) -> List[Dict]:
        params = []
        soup = BeautifulSoup(html_content, 'html.parser')
        
        for form in soup.find_all('form'):
            form_action = form.get('action', '')
            form_method = form.get('method', 'GET').upper()
            
            for input_field in form.find_all(['input', 'textarea', 'select']):
                input_name = input_field.get('name', '')
                input_value = input_field.get('value', '')
                input_type = input_field.get('type', 'text')
                
                if input_field.name == 'select' and not input_value:
                    options = input_field.find_all('option')
                    if options:
                        input_value = options[0].get('value', '')
                        option_values = [opt.get('value', '') for opt in options if opt.get('value')]
                        if option_values:
                            input_value = option_values[0]
                
                if input_name:
                    if form_action:
                        if form_action.startswith('http://') or form_action.startswith('https://'):
                            form_url = form_action
                        elif form_action.startswith('/'):
                            from urllib.parse import urlparse
                            parsed = urlparse(base_url)
                            form_url = f"{parsed.scheme}://{parsed.netloc}{form_action}"
                        else:
                            from urllib.parse import urljoin
                            form_url = urljoin(base_url, form_action)
                    else:
                        form_url = base_url
                    
                    param_info = {
                        'type': 'form',
                        'name': input_name,
                        'value': input_value,
                        'url': form_url,
                        'method': form_method,
                        'input_type': input_type,
                        'is_potential_ssrf': self._is_potential_ssrf_param(input_name, input_value)
                    }
                    params.append(param_info)
        
        for link in soup.find_all(['a', 'img', 'script', 'link', 'iframe']):
            if link.name in ['a', 'link']:
                attr_name = 'href'
            else:
                attr_name = 'src'
            attr_value = link.get(attr_name, '')
            
            if attr_value and self._is_url(attr_value):
                param_info = {
                    'type': 'link',
                    'name': attr_name,
                    'value': attr_value,
                    'url': base_url,
                    'is_potential_ssrf': True
                }
                params.append(param_info)

        # Basic JS endpoint discovery from inline scripts.
        for script in soup.find_all('script'):
            script_text = script.get_text() or ""
            params.extend(self.extract_from_javascript(script_text, base_url))
            script_type = (script.get("type") or "").lower()
            if "graphql" in script_type or "apollo" in script_text.lower():
                params.extend(self.extract_graphql_candidates(script_text, base_url))
        
        return params

    def extract_from_javascript(self, js_content: str, base_url: str) -> List[Dict]:
        params = []
        if not js_content:
            return params

        patterns = [
            r'fetch\(\s*[\'"]([^\'"]+)[\'"]',
            r'axios\.(?:get|post|put|delete)\(\s*[\'"]([^\'"]+)[\'"]',
            r'open\(\s*[\'"](?:GET|POST|PUT|DELETE)[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]',
            r'url\s*:\s*[\'"]([^\'"]+)[\'"]',
            r'endpoint\s*:\s*[\'"]([^\'"]+)[\'"]',
            r'["\'](/api/[^"\']+)["\']',
            r'["\'](/graphql[^"\']*)["\']',
        ]
        seen = set()
        for pattern in patterns:
            for m in re.finditer(pattern, js_content, re.IGNORECASE):
                endpoint = m.group(1)
                key = ("js_endpoint", endpoint)
                if key in seen:
                    continue
                seen.add(key)
                params.append(
                    {
                        "type": "js_endpoint",
                        "name": "endpoint",
                        "value": endpoint,
                        "url": base_url,
                        "is_potential_ssrf": self._is_potential_ssrf_param("endpoint", endpoint),
                    }
                )
        return params

    def extract_graphql_candidates(self, content: str, base_url: str) -> List[Dict]:
        params = []
        for match in re.finditer(r"\b(?:query|mutation)\b[\s\w]*\(([^)]*)\)", content, re.IGNORECASE | re.MULTILINE):
            args_blob = match.group(1)
            for arg in args_blob.split(","):
                candidate = arg.strip().split(":", 1)[0].strip("$ ")
                if candidate:
                    params.append(
                        {
                            "type": "graphql",
                            "name": candidate,
                            "value": "",
                            "url": base_url,
                            "is_potential_ssrf": self._is_potential_ssrf_param(candidate, ""),
                        }
                    )
        return params
    
    def extract_from_json(self, json_content: str, base_url: str) -> List[Dict]:
        params = []
        
        try:
            data = json.loads(json_content)
            self._extract_json_recursive(data, params, base_url, '')
        except json.JSONDecodeError:
            logger.warning(f"Failed to parse JSON: {base_url}")
        
        return params

    def extract_graphql_from_json(self, json_content: str, base_url: str) -> List[Dict]:
        params = []
        try:
            data = json.loads(json_content)
        except json.JSONDecodeError:
            return params
        query_text = data.get("query") if isinstance(data, dict) else None
        variables = data.get("variables") if isinstance(data, dict) else None
        if isinstance(query_text, str):
            params.extend(self.extract_graphql_candidates(query_text, base_url))
        if isinstance(variables, dict):
            for key, value in variables.items():
                params.append(
                    {
                        "type": "graphql",
                        "name": key,
                        "value": "" if value is None else str(value),
                        "url": base_url,
                        "is_potential_ssrf": self._is_potential_ssrf_param(key, "" if value is None else str(value)),
                    }
                )
        return params

    def extract_from_xml(self, xml_content: str, base_url: str) -> List[Dict]:
        params = []
        if not xml_content:
            return params
        tag_pattern = re.compile(r"<([a-zA-Z0-9:_-]+)>([^<]{0,512})</\1>")
        for match in tag_pattern.finditer(xml_content):
            tag_name = match.group(1)
            value = match.group(2).strip()
            if not value:
                continue
            params.append(
                {
                    "type": "xml",
                    "name": tag_name,
                    "value": value,
                    "url": base_url,
                    "is_potential_ssrf": self._is_potential_ssrf_param(tag_name, value),
                }
            )
        return params

    def extract_from_multipart(self, body_content: str, base_url: str, content_type: str = "") -> List[Dict]:
        params = []
        if not body_content or "multipart/form-data" not in (content_type or ""):
            return params
        for match in re.finditer(r'name="([^"]+)"(?:.*?\r?\n\r?\n)(.*?)(?:\r?\n--)', body_content, re.DOTALL):
            field_name = match.group(1)
            value = match.group(2).strip()
            params.append(
                {
                    "type": "multipart",
                    "name": field_name,
                    "value": value,
                    "url": base_url,
                    "is_potential_ssrf": self._is_potential_ssrf_param(field_name, value),
                }
            )
        return params
    
    def _extract_json_recursive(self, obj, params: List[Dict], base_url: str, path: str):
        if isinstance(obj, dict):
            for key, value in obj.items():
                current_path = f"{path}.{key}" if path else key
                
                if isinstance(value, (str, int, float)):
                    param_info = {
                        'type': 'json',
                        'name': current_path,
                        'value': str(value),
                        'url': base_url,
                        'is_potential_ssrf': self._is_potential_ssrf_param(key, str(value))
                    }
                    params.append(param_info)
                elif isinstance(value, (dict, list)):
                    self._extract_json_recursive(value, params, base_url, current_path)
        
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                current_path = f"{path}[{idx}]"
                if isinstance(item, (dict, list)):
                    self._extract_json_recursive(item, params, base_url, current_path)
    
    def _is_potential_ssrf_param(self, param_name: str, param_value: str) -> bool:
        param_lower = param_name.lower()
        for keyword in self.ssrf_keywords:
            if keyword in param_lower:
                return True
        
        if self._is_url(param_value):
            return True
        
        if self._is_ip_address(param_value):
            return True

        if self._looks_base64_url(param_value):
            return True
        
        return False
    
    def _is_url(self, value: str) -> bool:
        if not isinstance(value, str):
            return False
        
        url_patterns = [
            r'^https?://',
            r'^//',  # Protocol-relative URL
            r'^/[^/]',  # Absolute path
        ]
        
        for pattern in url_patterns:
            if re.match(pattern, value):
                return True
        
        return False
    
    def _is_ip_address(self, value: str) -> bool:
        if not isinstance(value, str):
            return False
        
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ip_pattern, value):
            return True
        
        return False
    
    def _looks_like_param(self, segment: str) -> bool:
        patterns = [
            r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',  # UUID
            r'^[0-9a-f]{32}$',  # MD5
            r'^\d+$',  # Numeric ID
        ]
        
        for pattern in patterns:
            if re.match(pattern, segment, re.IGNORECASE):
                return True
        
        return False

    def _looks_base64_url(self, value: str) -> bool:
        if not isinstance(value, str) or len(value) < 12:
            return False
        cleaned = value.strip()
        if not re.match(r"^[A-Za-z0-9+/=_-]+$", cleaned):
            return False
        padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
        try:
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
        except Exception:
            return False
        return self._is_url(decoded) or self._is_ip_address(decoded)
    
    def extract_all(self, url: str, html_content: str = None, json_content: str = None, extra_content: Dict[str, Any] = None) -> List[Dict]:
        all_params = []
        
        all_params.extend(self.extract_from_url(url))
        
        if html_content:
            all_params.extend(self.extract_from_html(html_content, url))
        
        if json_content:
            all_params.extend(self.extract_from_json(json_content, url))
            all_params.extend(self.extract_graphql_from_json(json_content, url))
            all_params.extend(self.extract_from_xml(json_content, url))

        # Optional Swagger/OpenAPI quick parse
        if json_content:
            try:
                data = json.loads(json_content)
                if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                    paths = data.get("paths", {}) or {}
                    for p in list(paths.keys())[:40]:
                        all_params.append(
                            {
                                "type": "openapi_path",
                                "name": "path",
                                "value": p,
                                "url": url,
                                "is_potential_ssrf": self._is_potential_ssrf_param("path", p),
                            }
                        )
            except Exception:
                pass

        if extra_content:
            body_content = extra_content.get("body")
            body_content_type = extra_content.get("content_type") or ""
            all_params.extend(self.extract_from_xml(body_content, url))
            all_params.extend(self.extract_from_multipart(body_content, url, body_content_type))
        all_params.extend(self.extract_header_candidates(url, all_params))
        all_params.extend(self.extract_cookie_candidates(url, all_params))
        
        seen = set()
        unique_params = []
        for param in all_params:
            key = (param['type'], param['name'], param.get('url', ''))
            if key not in seen:
                seen.add(key)
                contract = resolve_injection_point(param.get("type"))
                param["discovery_state"] = "executable" if contract.supported else "unsupported_with_reason"
                param["execution_contract"] = {
                    "executor_type": contract.executor_type,
                    "supported": contract.supported,
                    "reason": contract.reason,
                }
                param["sink_hint"] = self.classify_sink_hint(param)
                unique_params.append(param)
        
        return unique_params

    def classify_sink_hint(self, param: Dict[str, Any]) -> str:
        name = str(param.get("name") or "").lower()
        value = str(param.get("value") or "")
        ptype = str(param.get("type") or "").lower()
        if ptype in {"header", "cookie"}:
            return "hostname_or_url"
        if ptype in {"graphql", "json", "xml", "multipart"}:
            return "body_url"
        if ptype in {"path", "link", "js_endpoint", "openapi_path"}:
            return "resource_path"
        if self._is_ip_address(value):
            return "hostname_only"
        if self._is_url(value):
            return "full_url"
        if any(token in name for token in ["host", "domain", "server"]):
            return "hostname_only"
        if any(token in name for token in ["path", "file", "image", "avatar"]):
            return "resource_path"
        return "full_url"
