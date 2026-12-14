"""
OOB Monitor Module
Listens for and records out-of-band callbacks.
"""
import asyncio
import time
import json
import hashlib
import uuid
from datetime import datetime
from dataclasses import dataclass, asdict
from typing import Dict, Set, Optional, List, Iterable
from aiohttp import web
import dns.resolver
from utils.logger import setup_logger
from utils.config import Config

logger = setup_logger()

# Optional Interactsh client import
try:
    from modules.interactsh_client import InteractshClient
    INTERACTSH_AVAILABLE = True
except ImportError:
    INTERACTSH_AVAILABLE = False
    InteractshClient = None


@dataclass
class OOBEvent:
    event_id: str
    payload_id: str
    attempt_id: Optional[str]
    session_id: str
    timestamp: str
    request_sent_at: Optional[float]
    delta_ms: Optional[int]
    temporal_classification: str
    provider: str
    method: str
    path: str
    headers: Dict
    remote_addr: Optional[str]
    raw_request: Dict


class OOBMonitor:
    """Listens for and records OOB callbacks."""
    
    def __init__(self, oob_domain: str = None, port: int = None, use_interactsh: bool = False, interactsh_path: str = None, interactsh_server: str = None):
        """
        Args:
            oob_domain: OOB callback domain (used when Interactsh is disabled)
            port: HTTP callback server port
            use_interactsh: Enable Interactsh integration?
            interactsh_path: Path to interactsh-client.exe
            interactsh_server: Custom interactsh server
        """
        self.oob_domain = oob_domain or Config.OOB_DOMAIN
        self.port = port or Config.OOB_SERVER_PORT
        self.use_interactsh = use_interactsh
        self.interactsh_path = interactsh_path
        self.interactsh_server = interactsh_server
        
        self.callbacks: Dict[str, Dict] = {}  # payload_id -> callback_info (legacy compatible)
        self.payload_fingerprints: Dict[str, Dict] = {}  # payload_id -> payload metadata
        self.payload_index: Dict[str, Dict] = {}  # payload_id -> payload registration details
        self.attempt_index: Dict[str, List[Dict]] = {}  # payload_id -> attempts timeline
        self.oob_events: Dict[str, List[Dict]] = {}  # payload_id -> OOBEvent[]
        self.oob_stats: Dict[str, Dict] = {}  # payload_id -> event_count/first_seen/last_seen
        self._event_dedup_keys: Set[str] = set()
        self.dns_callbacks: Set[str] = set()
        self.http_callbacks: Set[str] = set()
        self.dns_event_feed: List[Dict] = []
        self.app = None
        self.runner = None
        self.site = None
        
        # Interactsh client
        self.interactsh_client: Optional[InteractshClient] = None
        if self.use_interactsh:
            if not INTERACTSH_AVAILABLE:
                logger.warning("InteractshClient module not found; falling back to HTTP callback mode.")
                self.use_interactsh = False
            else:
                try:
                    self.interactsh_client = InteractshClient(client_path=self.interactsh_path)
                    logger.info("Interactsh client ready")
                except Exception as e:
                    logger.warning(f"Failed to start Interactsh client: {e}; falling back to HTTP callback mode.")
                    self.use_interactsh = False
    
    async def start_http_server(self):
        """Start the HTTP callback server."""
        if self.use_interactsh and self.interactsh_client:
            # If Interactsh is enabled, HTTP server is not needed.
            logger.info("Interactsh mode is active; HTTP callback server is not started.")
            return
        
        self.app = web.Application()
        self.app.router.add_get('/{path:.*}', self.handle_http_callback)
        self.app.router.add_post('/{path:.*}', self.handle_http_callback)
        self.app.router.add_put('/{path:.*}', self.handle_http_callback)
        
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, '0.0.0.0', self.port)
        await self.site.start()
        
        logger.info(f"HTTP callback server started: http://0.0.0.0:{self.port}")
    
    async def start_interactsh(self):
        """Start the Interactsh client."""
        if not self.use_interactsh or not self.interactsh_client:
            return
        
        try:
            payload_domain = await self.interactsh_client.start(server=self.interactsh_server)
            self.oob_domain = payload_domain.split('.', 1)[1] if '.' in payload_domain else payload_domain
            logger.info(f"Interactsh started; payload domain: {payload_domain}")
            return payload_domain
        except Exception as e:
            logger.error(f"Failed to start Interactsh: {e}")
            raise
    
    async def stop_http_server(self):
        """Stop the HTTP callback server."""
        if self.use_interactsh and self.interactsh_client:
            # If Interactsh is enabled, there is no HTTP server to stop.
            return
        
        if self.site:
            await self.site.stop()
        if self.runner:
            await self.runner.cleanup()
        logger.info("HTTP callback server stopped")
    
    async def stop_interactsh(self):
        """Stop the Interactsh client."""
        if self.interactsh_client:
            await self.interactsh_client.stop()
    
    async def handle_http_callback(self, request):
        """
        Handle incoming HTTP callback requests.
        
        Args:
            request: aiohttp request object
            
        Returns:
            HTTP response
        """
        path = request.match_info.get('path', '')
        method = request.method
        headers = dict(request.headers)
        
        # Read query parameters
        query_params = dict(request.query)
        
        # Read body (if present)
        body = None
        try:
            body = await request.text()
        except:
            pass
        
        payload_id, session_id = self._extract_payload_identity(path, query_params, headers, request.host or "")

        if payload_id:
            callback_info = {
                'unique_id': payload_id,
                'payload_id': payload_id,
                'session_id': session_id,
                'type': 'http',
                'provider': 'local_http',
                'timestamp': datetime.now().isoformat(),
                'method': method,
                'path': path,
                'headers': headers,
                'query_params': query_params,
                'body': body,
                'remote_addr': request.remote
            }
            
            self.callbacks[payload_id] = callback_info
            self.http_callbacks.add(payload_id)
            self._register_oob_event(payload_id, session_id, callback_info)

            logger.warning(f"[SSRF DETECTED] HTTP Callback: {payload_id} - {method} {path}")
        
        # Return a response
        return web.Response(
            text=json.dumps({'status': 'ok'}),
            content_type='application/json'
        )
    
    def _extract_payload_identity(self, path: str, query_params: Dict, headers: Dict, host: str) -> tuple[Optional[str], Optional[str]]:
        # 1) path format: /<payload_id>
        path_parts = [p for p in path.strip("/").split("/") if p]
        if path_parts:
            p0 = path_parts[0]
            if len(p0) >= 6 and p0.isalnum():
                sid = query_params.get("s")
                if sid and isinstance(sid, str):
                    return p0, sid
                return p0, None

        # 2) subdomain format: <payload_id>.<session_id>.<oob_domain>
        host_clean = (host or "").split(":", 1)[0]
        if host_clean and host_clean.endswith(self.oob_domain):
            parts = host_clean.split(".")
            domain_parts = self.oob_domain.split(".")
            if len(parts) >= len(domain_parts) + 2:
                p0 = parts[0]
                p1 = parts[1]
                if p0 and p1 and p0.isalnum() and p1.isalnum():
                    return p0, p1

        # 3) query fallback
        candidate = query_params.get("id") or query_params.get("payload_id")
        if isinstance(candidate, str) and len(candidate) >= 6:
            sid = query_params.get("session_id")
            return candidate, sid if isinstance(sid, str) else None
        return None, None

    def _register_oob_event(self, payload_id: str, session_id: Optional[str], callback_info: Dict) -> None:
        method = callback_info.get("method", "GET")
        path = callback_info.get("path", "")
        provider = callback_info.get("provider") or callback_info.get("source") or "unknown"
        query_hash = hashlib.sha1(json.dumps(callback_info.get("query_params", {}), sort_keys=True).encode("utf-8")).hexdigest()[:12]
        body_hash = hashlib.sha1(str(callback_info.get("body") or "").encode("utf-8")).hexdigest()[:12]
        dedup = f"{payload_id}|{provider}|{method}|{path}|{query_hash}|{body_hash}|{session_id or 'unknown'}"
        dedup_hash = hashlib.sha1(dedup.encode("utf-8")).hexdigest()
        if dedup_hash in self._event_dedup_keys:
            return
        self._event_dedup_keys.add(dedup_hash)

        callback_ts_iso = callback_info.get("timestamp") or datetime.now().isoformat()
        request_sent_at = None
        attempt_id = None
        delta_ms = None
        behavior = "unknown"
        attempts = self.attempt_index.get(payload_id, [])
        if attempts:
            callback_dt = datetime.fromisoformat(callback_ts_iso)
            latest = self._match_attempt(callback_dt, attempts, session_id=session_id)
            attempt_id = latest.get("attempt_id")
            request_sent_at = latest.get("request_sent_at")
            if request_sent_at is not None:
                delta_ms = int(max((datetime.fromisoformat(callback_ts_iso) - datetime.fromtimestamp(float(request_sent_at))).total_seconds() * 1000, 0))
                if delta_ms < 1000:
                    behavior = "sync"
                elif delta_ms <= 10000:
                    behavior = "async"
                else:
                    behavior = "delayed"

        evt = OOBEvent(
            event_id=uuid.uuid4().hex[:12],
            payload_id=payload_id,
            attempt_id=attempt_id,
            session_id=session_id or "unknown",
            timestamp=callback_ts_iso,
            request_sent_at=request_sent_at,
            delta_ms=delta_ms,
            temporal_classification=behavior,
            provider=provider,
            method=method,
            path=path,
            headers=callback_info.get("headers", {}),
            remote_addr=callback_info.get("remote_addr"),
            raw_request={
                "query_params": callback_info.get("query_params", {}),
                "body": callback_info.get("body"),
                "attempt_id": attempt_id,
                "request_sent_at": request_sent_at,
                "delta_ms": delta_ms,
                "temporal_classification": behavior,
                "provider": provider,
            },
        )
        self.oob_events.setdefault(payload_id, []).append(asdict(evt))
        stat = self.oob_stats.setdefault(payload_id, {"event_count": 0, "first_seen": None, "last_seen": None})
        stat["event_count"] += 1
        stat["first_seen"] = stat["first_seen"] or evt.timestamp
        stat["last_seen"] = evt.timestamp

    def _match_attempt(self, callback_dt: datetime, attempts: List[Dict], session_id: Optional[str] = None) -> Dict:
        scoped_attempts = attempts
        if session_id:
            exact_session = [a for a in attempts if a.get("session_id") == session_id]
            if exact_session:
                scoped_attempts = exact_session

        callback_epoch = (callback_dt - datetime(1970, 1, 1)).total_seconds()
        past_attempts = [
            a for a in scoped_attempts
            if float(a.get("request_sent_at") or 0.0) <= callback_epoch
        ]
        candidate_pool = past_attempts or scoped_attempts
        return sorted(
            candidate_pool,
            key=lambda a: abs((callback_dt - datetime.fromtimestamp(float(a.get("request_sent_at") or 0.0))).total_seconds()),
        )[0]
    
    def check_dns_callback(self, unique_id: str) -> bool:
        """
        Check whether a DNS callback has been received.
        
        Args:
            unique_id: Unique ID to check
            
        Returns:
            True if a DNS callback was received
        """
        return unique_id in self.dns_callbacks
    
    def check_http_callback(self, unique_id: str) -> bool:
        """
        Check whether an HTTP callback has been received.
        
        Args:
            unique_id: Unique ID to check
            
        Returns:
            True if an HTTP callback was received
        """
        return unique_id in self.http_callbacks
    
    def get_callback_info(self, unique_id: str) -> Optional[Dict]:
        """
        Return callback information.
        
        Args:
            unique_id: Unique ID
            
        Returns:
            Callback information or None
        """
        # First, check local HTTP callbacks.
        if unique_id in self.callbacks:
            return self.callbacks[unique_id]
        
        # Then, check Interactsh callbacks (if enabled).
        if self.interactsh_client:
            return self.interactsh_client.get_callback_info(unique_id)
        
        return None
    
    def has_callback(self, unique_id: str) -> bool:
        """
        Check whether any callback has been received.
        
        Args:
            unique_id: Unique ID to check
            
        Returns:
            True if a callback was received
        """
        # First, check local callbacks.
        if unique_id in self.callbacks:
            return True
        
        # Then, check Interactsh callbacks.
        if self.interactsh_client:
            if self.interactsh_client.has_callback(unique_id):
                callback_info = self.interactsh_client.get_callback_info(unique_id)
                if callback_info:
                    normalized = self.interactsh_client.normalize_callback(unique_id, callback_info)
                    self.callbacks[unique_id] = normalized
                    self._register_oob_event(unique_id, normalized.get("session_id"), normalized)
                    if normalized.get('type') == 'dns':
                        self.dns_callbacks.add(unique_id)
                    elif normalized.get('type') in ['http', 'https']:
                        self.http_callbacks.add(unique_id)
                return True
        
        return False
    
    def register_callback(self, unique_id: str, callback_type: str, info: Dict = None):
        """
        Manually register a callback (primarily for DNS support).
        
        Args:
            unique_id: Unique ID
            callback_type: 'dns' or 'http'
            info: Extra information
        """
        if callback_type == 'dns':
            self.dns_callbacks.add(unique_id)
        elif callback_type == 'http':
            self.http_callbacks.add(unique_id)
        
        if info:
            callback_info = {
                'unique_id': unique_id,
                'payload_id': unique_id,
                'session_id': (info or {}).get('session_id'),
                'type': callback_type,
                'provider': info.get('provider', 'local_http') if info else 'local_http',
                'timestamp': datetime.now().isoformat(),
                **info
            }
            self.callbacks[unique_id] = callback_info
            self._register_oob_event(unique_id, callback_info.get('session_id'), callback_info)

    def ingest_dns_event(self, dns_event: Dict) -> bool:
        dns_event = dns_event or {}
        query = str(dns_event.get("query") or dns_event.get("hostname") or "").strip(".")
        if not query:
            return False
        payload_id, session_id = self._extract_payload_identity("", {"payload_id": dns_event.get("payload_id"), "session_id": dns_event.get("session_id")}, {}, query)
        if not payload_id:
            labels = query.split(".")
            if labels and len(labels[0]) >= 6 and labels[0].isalnum():
                payload_id = labels[0]
            if len(labels) > 1 and labels[1].isalnum():
                session_id = session_id or labels[1]
        if not payload_id:
            return False
        info = {
            "session_id": session_id,
            "method": "DNS",
            "path": query,
            "headers": {},
            "query_params": {},
            "provider": dns_event.get("provider", "local_dns"),
            "timestamp": dns_event.get("timestamp") or datetime.now().isoformat(),
            "body": dns_event.get("raw"),
            "remote_addr": dns_event.get("resolver"),
            "type": "dns",
        }
        self.register_callback(payload_id, "dns", info)
        return True

    def queue_dns_event(self, dns_event: Dict) -> None:
        if dns_event:
            self.dns_event_feed.append(dns_event)

    def _drain_dns_feed(self) -> int:
        ingested = 0
        while self.dns_event_feed:
            event = self.dns_event_feed.pop(0)
            if self.ingest_dns_event(event):
                ingested += 1
        return ingested

    def register_payload_fingerprint(self, unique_id: str, payload_info: Dict) -> None:
        if not unique_id:
            return
        self.payload_fingerprints[unique_id] = payload_info or {}
        self.payload_index[unique_id] = payload_info or {}

    def get_payload_fingerprint(self, unique_id: str) -> Optional[Dict]:
        return self.payload_fingerprints.get(unique_id)

    def get_oob_events(self, payload_id: str) -> List[Dict]:
        return self.oob_events.get(payload_id, [])

    def get_payload_stats(self, payload_id: str) -> Dict:
        return self.oob_stats.get(payload_id, {"event_count": 0, "first_seen": None, "last_seen": None})

    def get_total_event_count(self, payload_ids: Optional[Iterable[str]] = None) -> int:
        if payload_ids is None:
            return sum(stat.get("event_count", 0) for stat in self.oob_stats.values())
        total = 0
        for payload_id in payload_ids:
            total += self.get_payload_stats(payload_id).get("event_count", 0)
        return total

    async def wait_for_callbacks(
        self,
        payload_ids: Iterable[str],
        max_wait: float,
        poll_interval: float = 0.5,
        quiet_window: float = 1.0,
    ) -> Dict[str, int]:
        payload_ids = [p for p in payload_ids if p]
        if not payload_ids or max_wait <= 0:
            return {"event_count": self.get_total_event_count(payload_ids), "polls": 0}

        started = time.time()
        last_seen_count = self.get_total_event_count(payload_ids)
        last_growth_at = started
        polls = 0

        while time.time() - started < max_wait:
            polls += 1
            self._drain_dns_feed()
            current_count = self.get_total_event_count(payload_ids)
            if current_count > last_seen_count:
                last_seen_count = current_count
                last_growth_at = time.time()
            elif current_count > 0 and (time.time() - last_growth_at) >= quiet_window:
                break
            await asyncio.sleep(poll_interval)

        return {"event_count": last_seen_count, "polls": polls}

    def register_attempt(self, payload_id: str, attempt_id: str, request_sent_at: float, session_id: Optional[str]) -> None:
        if not payload_id:
            return
        self.attempt_index.setdefault(payload_id, []).append(
            {
                "attempt_id": attempt_id,
                "request_sent_at": request_sent_at,
                "session_id": session_id,
            }
        )
    
    def get_all_callbacks(self) -> Dict[str, Dict]:
        """
        Return all known callbacks.
        
        Returns:
            Callback dictionary
        """
        all_callbacks = self.callbacks.copy()
        
        # Merge Interactsh callbacks (if any).
        if self.interactsh_client:
            interactsh_callbacks = self.interactsh_client.get_all_callbacks()
            all_callbacks.update(interactsh_callbacks)
        
        return all_callbacks
    
    def get_payload_domain(self) -> str:
        """
        Return the payload domain.
        
        Returns:
            Payload domain
        """
        if self.use_interactsh and self.interactsh_client:
            payload_domain = self.interactsh_client.get_payload_domain()
            if payload_domain:
                return payload_domain
        
        return self.oob_domain
    
    def generate_payload(self, unique_id: str = None) -> str:
        """
        Generate a payload URL.
        
        Args:
            unique_id: Optional unique ID
            
        Returns:
            Payload URL
        """
        if self.use_interactsh and self.interactsh_client:
            return self.interactsh_client.generate_payload(unique_id=unique_id)
        
        # HTTP callback mode.
        if unique_id:
            return f"http://{unique_id}.{self.oob_domain}"
        else:
            return f"http://{self.oob_domain}"
    
    def clear_callbacks(self):
        """Clear all stored callbacks."""
        self.callbacks.clear()
        self.dns_callbacks.clear()
        self.http_callbacks.clear()
        self.payload_fingerprints.clear()
        self.payload_index.clear()
        self.attempt_index.clear()
        self.oob_events.clear()
        self.oob_stats.clear()
        self._event_dedup_keys.clear()
        
        if self.interactsh_client:
            self.interactsh_client.clear_callbacks()
        
        logger.info("Callbacks cleared")
    
    async def monitor_dns(self, unique_ids: Set[str], check_interval: int = 5, max_wait: int = 60):
        """
        Monitor DNS callbacks via an external DNS logging service.
        
        Note: This function requires an external DNS logging service.
        In real deployments you could poll services such as dnslog.cn or Burp Collaborator.
        
        Args:
            unique_ids: Unique IDs to monitor
            check_interval: Poll interval (seconds)
            max_wait: Maximum wait time (seconds)
        """
        logger.info(f"Starting DNS callback monitoring ({len(unique_ids)} unique ID(s))")
        start_time = time.time()
        
        while time.time() - start_time < max_wait:
            ingested = self._drain_dns_feed()
            if ingested:
                logger.info("Ingested %s DNS callback event(s) from local/provider feed", ingested)
            if any(uid in self.dns_callbacks for uid in unique_ids):
                break
            await asyncio.sleep(check_interval)
        
        logger.info("DNS callback monitoring completed")
