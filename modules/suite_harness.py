"""
Local mock SSRF harness for SSRForcer.

This server provides deterministic endpoints that simulate SSRF behaviors
without making real outbound requests.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Optional

from aiohttp import web, ClientSession, ClientTimeout


_UNIQUE_ID_RE = re.compile(r"(?i)(?:https?://|//)([a-z0-9]{6,})\.")


def _extract_unique_id(value: str) -> Optional[str]:
    if not value or not isinstance(value, str):
        return None
    m = _UNIQUE_ID_RE.search(value)
    if m:
        return m.group(1)
    return None


async def _trigger_oob_http(oob_port: int, unique_id: str) -> None:
    # SSRForcer's OOBMonitor parses unique_id from path parts; use "/{unique_id}/callback".
    url = f"http://127.0.0.1:{oob_port}/{unique_id}/callback?id={unique_id}"
    timeout = ClientTimeout(total=2)
    async with ClientSession(timeout=timeout) as session:
        try:
            await session.get(url)
        except Exception:
            # Harness should never fail the test due to callback timing/network issues.
            pass


def _contains_any(value: str, needles: list[str]) -> bool:
    value_l = value.lower()
    return any(n.lower() in value_l for n in needles)


def _scan_json_for_strings(obj: Any) -> list[str]:
    out: list[str] = []

    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_scan_json_for_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_scan_json_for_strings(item))

    return out


class SSRFMockHarness:
    def __init__(self, *, port: int, oob_port: int):
        self.port = port
        self.oob_port = oob_port

        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self._app: Optional[web.Application] = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        app = web.Application()

        # Query endpoints (accept GET + POST; SSRForcer may send baseline GETs).
        app.router.add_get("/suite/query/oob", self.handle_query_oob_http)
        app.router.add_post("/suite/query/oob", self.handle_query_oob_http)

        app.router.add_get("/suite/query/internal", self.handle_query_internal_ip)
        app.router.add_post("/suite/query/internal", self.handle_query_internal_ip)

        app.router.add_get("/suite/query/cloud", self.handle_query_cloud_metadata)
        app.router.add_post("/suite/query/cloud", self.handle_query_cloud_metadata)

        app.router.add_get("/suite/query/whitelist", self.handle_query_whitelist_filter)
        app.router.add_post("/suite/query/whitelist", self.handle_query_whitelist_filter)

        # JSON template endpoint: GET returns JSON; POST receives fuzzed JSON.
        app.router.add_get("/suite/json_template", self.handle_json_template_get)
        app.router.add_post("/suite/json_template", self.handle_json_template_post)

        # Form template endpoint: GET returns HTML; POST receives fuzzed form.
        app.router.add_get("/suite/form_template", self.handle_form_template_get)
        app.router.add_post("/suite/receive_form", self.handle_receive_form_post)

        self._app = app
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, "127.0.0.1", self.port)
        await self._site.start()

    async def stop(self) -> None:
        if self._site:
            await self._site.stop()
        if self._runner:
            await self._runner.cleanup()
        self._site = None
        self._runner = None
        self._app = None

    async def handle_query_oob_http(self, request: web.Request) -> web.Response:
        # Expected query param name is "url", but keep it flexible: first query value wins.
        query = request.query
        value = next(iter(query.values()), "")
        unique_id = _extract_unique_id(value)
        if unique_id:
            await _trigger_oob_http(self.oob_port, unique_id)
        return web.json_response({"ok": True, "unique_id": unique_id})

    async def handle_query_internal_ip(self, request: web.Request) -> web.Response:
        query = request.query
        value = next(iter(query.values()), "")

        # Only simulate response evidence; do not send OOB callbacks for this endpoint.
        internal_hits = []
        if _contains_any(value, ["127.0.0.1", "localhost", "0.0.0.0", "10.", "192.168.", "169.254."]):
            internal_hits.append("127.0.0.1")

        if internal_hits:
            body = "request succeeded; evidence: 127.0.0.1"
        else:
            body = "request succeeded; no internal address evidence"
        return web.Response(text=body, content_type="text/plain")

    async def handle_query_cloud_metadata(self, request: web.Request) -> web.Response:
        query = request.query
        value = next(iter(query.values()), "")

        # Only simulate response evidence; do not send OOB callbacks for this endpoint.
        if _contains_any(value, ["169.254.169.254", "metadata", "instance-id", "security-credentials"]):
            body = (
                "cloud metadata blocked? evidence:\n"
                "169.254.169.254/latest/meta-data/instance-id\n"
                "security-credentials"
            )
        else:
            body = "ok; no cloud metadata evidence"
        return web.Response(text=body, content_type="text/plain")

    async def handle_query_whitelist_filter(self, request: web.Request) -> web.Response:
        query = request.query
        value = query.get("url") or next(iter(query.values()), "")

        # Simulate a typical whitelist rejection. If a "bypass-ish" payload is used,
        # return internal IP evidence to help SSRForcer infer impact.
        bypass = "%2523@" in value or "@" in value and "%23" in value
        if bypass:
            body = "whitelist bypass accepted; internal evidence: 127.0.0.1"
        else:
            body = "Request blocked by whitelist: host not permitted"
        return web.Response(text=body, content_type="text/plain")

    async def handle_json_template_get(self, request: web.Request) -> web.Response:
        # Nested key (outer.url) ensures recursive JSON path building is exercised.
        template = {
            "outer": {
                "url": "http://example.com/safe",
            },
            "items": [{"c": "http://example.com/also-safe"}],
        }
        return web.json_response(template)

    async def handle_json_template_post(self, request: web.Request) -> web.Response:
        try:
            data = await request.json()
        except Exception:
            data = {}

        # OOB endpoint for this case: trigger callback if any string payload contains unique_id.
        strings = _scan_json_for_strings(data)
        unique_id: Optional[str] = None
        for s in strings:
            unique_id = _extract_unique_id(s)
            if unique_id:
                break

        if unique_id:
            await _trigger_oob_http(self.oob_port, unique_id)

        return web.json_response({"ok": True, "unique_id": unique_id})

    async def handle_form_template_get(self, request: web.Request) -> web.Response:
        # The input name is "url" to ensure SSRForcer payload selection generates external callbacks.
        html = """
<!doctype html>
<html>
  <body>
    <form action="/suite/receive_form" method="POST">
      <input type="hidden" name="csrf" value="token123"/>
      <input type="text" name="url" value="http://example.com/safe"/>
      <button type="submit">Submit</button>
    </form>
  </body>
</html>
""".strip()
        # aiohttp disallows "charset=..." inside content_type; keep it simple.
        return web.Response(text=html, content_type="text/html")

    async def handle_receive_form_post(self, request: web.Request) -> web.Response:
        try:
            form = await request.post()
        except Exception:
            form = {}

        value = None
        if hasattr(form, "get"):
            value = form.get("url") or next(iter(form.values()), "")
        else:
            value = ""

        unique_id = _extract_unique_id(value or "")
        if unique_id:
            await _trigger_oob_http(self.oob_port, unique_id)

        return web.json_response({"ok": True, "unique_id": unique_id})

