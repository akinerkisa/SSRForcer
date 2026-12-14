import re
import hashlib
import statistics
from typing import Dict, List, Optional
from utils.logger import setup_logger

logger = setup_logger()


class ResponseAnalyzer:
    
    def __init__(self):
        self.internal_ip_patterns = [
            r'127\.0\.0\.1',
            r'localhost',
            r'10\.\d+\.\d+\.\d+',
            r'172\.(1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+',
            r'192\.168\.\d+\.\d+',
            r'169\.254\.\d+\.\d+',
            r'0\.0\.0\.0',
        ]
        
        self.error_patterns = [
            r'connection (refused|timeout|reset)',
            r'no route to host',
            r'name or service not known',
            r'network is unreachable',
            r'connection refused',
            r'invalid url',
            r'failed to connect',
            r'could not resolve',
            r'could not connect',
            r'external stock check',
        ]
        
        self.cloud_metadata_patterns = [
            r'169\.254\.169\.254',
            r'metadata',
            r'instance-id',
            r'ami-id',
            r'security-credentials',
        ]
        
        self.whitelist_patterns = [
            r'must be',
            r'whitelist',
            r'allowed',
            r'permitted',
            r'external.*host',
            r'invalid.*host',
            r'host.*must',
            r'not.*allowed',
            r'blocked',
            r'rejected',
        ]
    
    def analyze_response(self, response: Dict, oob_monitor=None, baseline_response: Dict = None) -> Dict:
        analysis = {
            'is_ssrf': False,
            'confidence': 'low',
            'indicators': [],
            'signals': [],
            'signal_score': 0.0,
            'response': response
        }
        analysis['response_cluster'] = self.response_cluster_key(response)
        analysis['header_fingerprint'] = self.header_fingerprint(response)
        baseline_no_diff = False
        payload_info = response.get("payload_info") or {}
        self._apply_trace_ids(analysis, response)
        skip_reason = payload_info.get("skip_reason")
        if skip_reason:
            analysis["indicators"].append(
                {
                    "type": "unsupported_injection_point",
                    "message": skip_reason,
                }
            )
            return analysis
        
        if oob_monitor and response.get('payload_info'):
            unique_id = response['payload_info'].get('unique_id')
            if unique_id and oob_monitor.has_callback(unique_id):
                analysis['is_ssrf'] = True
                analysis['confidence'] = 'high'
                analysis['indicators'].append({
                    'type': 'oob_callback',
                    'message': f'OOB callback detected: {unique_id}',
                    'callback_info': oob_monitor.get_callback_info(unique_id)
                })
                analysis['signals'].append({
                    'name': 'oob_callback',
                    'category': 'oob',
                    'score': 100.0,
                    'details': {'unique_id': unique_id},
                })
                analysis['signal_score'] += 100.0
                self._apply_trace_ids(analysis, response)
                return analysis
        
        if baseline_response:
            cmp = self.compare_responses(baseline_response, response)
            analysis['baseline_compare'] = cmp
            stability = cmp.get("stability") or {}
            if not cmp.get('has_differences'):
                baseline_no_diff = True
                analysis['indicators'].append({
                    'type': 'baseline_match',
                    'message': 'No differences vs baseline (false positive reduced)'
                })
            else:
                diff_score = 0.0
                if cmp['differences'].get('status_code_diff'):
                    diff_score += 8.0
                if cmp['differences'].get('response_time_diff'):
                    diff_score += 12.0
                if cmp['differences'].get('size_diff'):
                    diff_score += 5.0
                if cmp['differences'].get('content_diff'):
                    diff_score += 10.0
                if stability.get("dynamic_baseline"):
                    diff_score = max(diff_score - 8.0, 0.0)
                if diff_score > 0:
                    analysis['signals'].append({
                        'name': 'baseline_differential',
                        'category': 'differential',
                        'score': diff_score,
                        'details': {**cmp['differences'], "stability": stability},
                    })
                    analysis['signal_score'] += diff_score
                if cmp['differences'].get('token_diff_count', 0) >= 3:
                    structured_score = min(5.0 + cmp['differences']['token_diff_count'], 15.0)
                    if stability.get("dynamic_baseline"):
                        structured_score = max(structured_score - 4.0, 0.0)
                    analysis['signals'].append({
                        'name': 'structured_diff',
                        'category': 'differential',
                        'score': structured_score,
                        'details': {'token_diff_count': cmp['differences']['token_diff_count'], "stability": stability},
                    })
                    analysis['signal_score'] += structured_score

        response_time = response.get('response_time', 0)
        if response_time > 5:  # 5 saniyeden uzun
            analysis['indicators'].append({
                'type': 'response_time',
                'message': f'High response time: {response_time:.2f}s',
                'value': response_time
            })
            analysis['signals'].append({
                'name': 'timing_anomaly',
                'category': 'timing',
                'score': min(response_time * 2.0, 20.0),
                'details': {'response_time': response_time},
            })
            analysis['signal_score'] += min(response_time * 2.0, 20.0)
        
        content = response.get('content', '')
        reflected_input = self.detect_reflected_input(content, payload_info.get("payload"))
        
        status_code = response.get('status_code')
        if status_code:
            if status_code == 500:
                content_lower = content.lower() if content else ''
                if 'could not connect' in content_lower or 'connection' in content_lower:
                    analysis['is_ssrf'] = True
                    analysis['confidence'] = 'medium'
                    analysis['indicators'].append({
                        'type': 'status_500_connection_error',
                        'message': '500 error + connection error (SSRF indicator)',
                        'status_code': status_code,
                        'note': 'The payload may have succeeded; try exploitation'
                    })
                else:
                    analysis['indicators'].append({
                        'type': 'status_code',
                        'message': f'Server error: {status_code}',
                        'value': status_code
                    })
                    if analysis['confidence'] == 'low':
                        analysis['confidence'] = 'medium'
            elif status_code in [502, 503, 504]:
                analysis['indicators'].append({
                    'type': 'status_code',
                    'message': f'Suspicious status code: {status_code}',
                    'value': status_code
                })
                analysis['confidence'] = 'medium'
        
        if content:
            header_fp = analysis.get("header_fingerprint") or {}
            if header_fp.get("internal_proxy_hint"):
                analysis['signals'].append({
                    'name': 'proxy_fingerprint',
                    'category': 'headers',
                    'score': 6.0,
                    'details': header_fp,
                })
                analysis['signal_score'] += 6.0
            for pattern in self.whitelist_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    analysis['indicators'].append({
                        'type': 'whitelist_filter',
                        'message': f'Whitelist filter detected: {pattern}',
                        'pattern': pattern,
                        'suggestion': 'Use whitelist bypass payloads'
                    })
                    if analysis['confidence'] == 'low':
                        analysis['confidence'] = 'medium'
                    break
            
            payload_str = str(payload_info.get("payload") or "")
            for pattern in self.internal_ip_patterns:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    # Reflection guard: a "leaked" internal IP that is simply the injected
                    # host echoed back proves nothing. Keep the signal visible (detection-
                    # first) but flag it and do NOT promote to high; ssrf_verdict discounts it.
                    reflected = bool(reflected_input) or any(str(m) in payload_str for m in matches)
                    analysis['is_ssrf'] = True
                    if not reflected:
                        analysis['confidence'] = 'high'
                    analysis['indicators'].append({
                        'type': 'internal_ip',
                        'message': f'Internal IP detected: {matches[0]}',
                        'matches': matches,
                        'reflected': reflected,
                    })
                    score = 5.0 if reflected else 30.0
                    analysis['signals'].append({
                        'name': 'internal_ip_leakage',
                        'category': 'content',
                        'score': score,
                        'details': {'match': matches[0], 'reflected': reflected},
                    })
                    analysis['signal_score'] += score
                    break

            for pattern in self.cloud_metadata_patterns:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    reflected = bool(reflected_input) or (m.group(0) in payload_str)
                    analysis['is_ssrf'] = True
                    if not reflected:
                        analysis['confidence'] = 'high'
                    analysis['indicators'].append({
                        'type': 'cloud_metadata',
                        'message': 'Cloud metadata endpoint detected',
                        'pattern': pattern,
                        'reflected': reflected,
                    })
                    score = 6.0 if reflected else 35.0
                    analysis['signals'].append({
                        'name': 'cloud_metadata_signature',
                        'category': 'content',
                        'score': score,
                        'details': {'pattern': pattern, 'reflected': reflected},
                    })
                    analysis['signal_score'] += score
                    break
            
            for pattern in self.error_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    has_internal_ip_in_error = False
                    for ip_pattern in self.internal_ip_patterns:
                        if re.search(ip_pattern, content, re.IGNORECASE):
                            has_internal_ip_in_error = True
                            analysis['is_ssrf'] = True
                            analysis['confidence'] = 'high'
                            break
                    
                    status_code = response.get('status_code', 0)
                    if status_code == 500 and ('could not connect' in content.lower() or 'connection' in content.lower()):
                        analysis['is_ssrf'] = True
                        if analysis['confidence'] != 'high':
                            analysis['confidence'] = 'medium'
                        analysis['indicators'].append({
                            'type': 'connection_error_500',
                            'message': '500 error + connection error (SSRF indicator)',
                            'pattern': pattern,
                            'status_code': status_code,
                            'note': 'The payload may have succeeded; whitelist bypass may be required'
                        })
                        analysis['signals'].append({
                            'name': 'connection_error_ssrf_hint',
                            'category': 'error',
                            'score': 18.0,
                            'details': {'status_code': status_code, 'pattern': pattern},
                        })
                        analysis['signal_score'] += 18.0
                    else:
                        analysis['indicators'].append({
                            'type': 'error_pattern',
                            'message': f'Connection error pattern: {pattern}',
                            'pattern': pattern,
                            'has_internal_ip': has_internal_ip_in_error
                        })
                        if not has_internal_ip_in_error and analysis['confidence'] == 'low':
                            analysis['confidence'] = 'medium'
        
        error = response.get('error')
        if error:
            error_lower = error.lower()
            has_internal_ip_in_error = False
            for ip_pattern in self.internal_ip_patterns:
                if re.search(ip_pattern, error, re.IGNORECASE):
                    has_internal_ip_in_error = True
                    analysis['is_ssrf'] = True
                    analysis['confidence'] = 'high'
                    break
            
            if 'timeout' in error_lower:
                analysis['indicators'].append({
                    'type': 'timeout',
                    'message': 'Request timeout',
                    'error': error,
                    'has_internal_ip': has_internal_ip_in_error
                })
            elif 'connection' in error_lower:
                analysis['indicators'].append({
                    'type': 'connection_error',
                'message': 'Connection error (possible SSRF indicator)',
                    'error': error,
                    'has_internal_ip': has_internal_ip_in_error
                })
                if has_internal_ip_in_error and analysis['confidence'] != 'high':
                    analysis['confidence'] = 'high'
        
        response_size = response.get('response_size', 0)
        if response_size == 0 and status_code not in [204, 304]:
            analysis['indicators'].append({
                'type': 'empty_response',
                'message': 'Empty response (possible SSRF)',
                'size': response_size
            })

        # Strong FP guard: if fuzzed response is effectively baseline-equivalent
        # and there is no OOB signal, suppress SSRF classification.
        if baseline_no_diff and not any(s.get('name') == 'oob_callback' for s in analysis.get('signals', [])):
            if analysis.get('signal_score', 0.0) <= 40.0:
                analysis['is_ssrf'] = False
                analysis['confidence'] = 'low'
        if reflected_input and analysis.get('signal_score', 0.0) < 50.0:
            analysis['is_ssrf'] = False
            analysis['confidence'] = 'low'
            analysis['indicators'].append(
                {
                    "type": "reflected_input_guard",
                    "message": "Payload appears reflected in response; lowering confidence",
                }
            )
        
        self._apply_trace_ids(analysis, response)
        return analysis

    def _apply_trace_ids(self, analysis: Dict, response: Dict) -> None:
        """Propagate request_id / attempt_id onto the analysis record and each signal."""
        pi = response.get("payload_info") or {}
        rid = pi.get("request_id") or response.get("request_id")
        aid = pi.get("attempt_id") or response.get("attempt_id")
        if rid:
            analysis["request_id"] = rid
        if aid:
            analysis["attempt_id"] = aid
        for sig in analysis.get("signals") or []:
            if rid:
                sig.setdefault("request_id", rid)
            if aid:
                sig.setdefault("attempt_id", aid)
    
    def analyze_batch(self, responses: List[Dict], oob_monitor=None, baseline_map: Dict = None) -> List[Dict]:
        results = []
        clusters: Dict[str, int] = {}
        for response in responses:
            baseline = None
            if baseline_map and response.get('payload_info'):
                pi = response.get('payload_info', {})
                base_url = pi.get('base_url') or response.get('url')
                key = (base_url, pi.get('param_name'), pi.get('param_type'))
                baseline = baseline_map.get(key)
            analysis = self.analyze_response(response, oob_monitor, baseline_response=baseline)
            results.append(analysis)
            ck = analysis.get("response_cluster")
            if ck:
                clusters[ck] = clusters.get(ck, 0) + 1
        for analysis in results:
            ck = analysis.get("response_cluster")
            if ck:
                analysis["cluster_size"] = clusters.get(ck, 1)
        return results
    
    def filter_ssrf_candidates(self, analyses: List[Dict]) -> List[Dict]:
        candidates = []
        for analysis in analyses:
            if analysis['is_ssrf'] or analysis['confidence'] in ['high', 'medium']:
                candidates.append(analysis)
        return candidates
    
    def compare_responses(self, baseline: Dict, fuzzed: Dict) -> Dict:
        baseline_samples = baseline if isinstance(baseline, list) else [baseline]
        baseline_samples = [item for item in baseline_samples if item]
        baseline_anchor = baseline_samples[0] if baseline_samples else {}
        base_rts = [float(item.get('response_time') or 0.0) for item in baseline_samples]
        base_sizes = [int(item.get('response_size') or 0) for item in baseline_samples]
        base_statuses = {item.get('status_code') for item in baseline_samples if item.get('status_code') is not None}
        base_rt = statistics.mean(base_rts) if base_rts else 0.0
        fuzz_rt = float(fuzzed.get('response_time') or 0.0)
        base_sz = int(statistics.mean(base_sizes)) if base_sizes else 0
        fuzz_sz = int(fuzzed.get('response_size') or 0)
        base_tokens = self.tokenize_content(baseline_anchor.get('content') or '')
        fuzz_tokens = self.tokenize_content(fuzzed.get('content') or '')
        token_diff_count = len(base_tokens.symmetric_difference(fuzz_tokens))
        rt_stdev = statistics.pstdev(base_rts) if len(base_rts) > 1 else 0.0
        size_stdev = statistics.pstdev(base_sizes) if len(base_sizes) > 1 else 0.0
        dynamic_baseline = rt_stdev > 0.35 or size_stdev > 512 or len(base_statuses) > 1
        differences = {
            'status_code_diff': bool(base_statuses) and fuzzed.get('status_code') not in base_statuses,
            'response_time_diff': abs(base_rt - fuzz_rt) > max(1.0, rt_stdev * 3),
            'size_diff': abs(base_sz - fuzz_sz) > max(1000, int(size_stdev * 3)),
            'content_diff': baseline_anchor.get('content') != fuzzed.get('content'),
            'token_diff_count': token_diff_count,
        }
        
        return {
            'has_differences': any(differences.values()),
            'differences': differences,
            'baseline': baseline_anchor,
            'baseline_sample_count': len(baseline_samples),
            'stability': {
                'dynamic_baseline': dynamic_baseline,
                'response_time_stdev': rt_stdev,
                'response_size_stdev': size_stdev,
                'status_codes': sorted(base_statuses),
            },
            'fuzzed': fuzzed
        }

    def response_cluster_key(self, response: Dict) -> str:
        headers = response.get("headers") or {}
        content = response.get("content") or ""
        key = json_safe(headers.get("Content-Type")) + "|" + json_safe(headers.get("Server")) + "|" + str(response.get("status_code"))
        body_hash = hashlib.sha1(content.encode("utf-8", errors="ignore")).hexdigest()[:16]
        return f"{key}|{body_hash}"

    def header_fingerprint(self, response: Dict) -> Dict:
        headers = response.get("headers") or {}
        interesting = {
            "Server": headers.get("Server"),
            "Via": headers.get("Via"),
            "X-Powered-By": headers.get("X-Powered-By"),
        }
        x_headers = {k: v for k, v in headers.items() if k.lower().startswith("x-")}
        proxy_hint = bool(interesting.get("Via")) or any(k.lower() in {"x-forwarded-for", "x-forwarded-host", "x-proxy-id"} for k in x_headers)
        return {
            "interesting": interesting,
            "x_headers": x_headers,
            "internal_proxy_hint": proxy_hint,
        }

    def detect_reflected_input(self, content: str, payload: str) -> bool:
        if not content or not payload:
            return False
        token = str(payload)[:64]
        return token in str(content)

    def tokenize_content(self, content: str) -> set[str]:
        if not content:
            return set()
        return {tok for tok in re.split(r"[^a-zA-Z0-9_\-:/\.]+", str(content).lower()) if tok}


def json_safe(value) -> str:
    if value is None:
        return ""
    return str(value)
