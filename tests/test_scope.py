"""Istek kapsami: yalniz hedef host (+ --allow-host); redirect dahil."""
import asyncio

from aiohttp import web

from modules.request_engine import RequestEngine


def test_in_scope_rules():
    e = RequestEngine(allowed_hosts={"target.example"})
    assert e.in_scope("http://target.example:8080/x")
    assert e.in_scope("http://TARGET.example/x")
    assert not e.in_scope("http://169.254.169.254/latest/meta-data")
    assert not e.in_scope("http://evil.example/")
    assert RequestEngine().in_scope("http://anything/")  # scope yoksa serbest


def test_out_of_scope_request_is_skipped():
    async def go():
        async with RequestEngine(allowed_hosts={"127.0.0.1"}, rate_limit=0) as e:
            return await e.send_request("http://localhost:9/x")
    r = asyncio.run(go())
    assert r["error"].startswith("out_of_scope") and r["status_code"] is None


def test_redirect_leaving_scope_is_blocked():
    async def go():
        async def hop(request):
            raise web.HTTPFound("http://localhost:9/internal")
        app = web.Application()
        app.router.add_get("/hop", hop)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            async with RequestEngine(allowed_hosts={"127.0.0.1"}, rate_limit=0) as e:
                return await e.send_request(f"http://127.0.0.1:{port}/hop", allow_redirects=True)
        finally:
            await runner.cleanup()
    r = asyncio.run(go())
    assert "out_of_scope redirect blocked" in (r["error"] or "")


def test_initial_fetch_redirect_leaving_scope_is_blocked():
    from main import SSRForcer

    hits = []

    async def go():
        async def secret(request):
            hits.append(1)
            return web.Response(text="internal")

        async def hop(request):
            raise web.HTTPFound(f"http://localhost:{port_b}/secret")

        a, b = web.Application(), web.Application()
        a.router.add_get("/hop", hop)
        b.router.add_get("/secret", secret)
        ra, rb = web.AppRunner(a), web.AppRunner(b)
        await ra.setup()
        await rb.setup()
        sa, sb = web.TCPSite(ra, "127.0.0.1", 0), web.TCPSite(rb, "127.0.0.1", 0)
        await sa.start()
        await sb.start()
        port_a = sa._server.sockets[0].getsockname()[1]
        port_b = sb._server.sockets[0].getsockname()[1]
        try:
            return await SSRForcer(enable_oob_requests=False).fetch_url_content(f"http://127.0.0.1:{port_a}/hop")
        finally:
            await ra.cleanup()
            await rb.cleanup()

    html, js = asyncio.run(go())
    assert html is None and js is None and not hits


def test_redirect_via_uri_header_is_blocked():
    async def go():
        async def hop(request):
            return web.Response(status=302, headers={"URI": "http://localhost:9/internal"})
        app = web.Application()
        app.router.add_get("/hop", hop)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            async with RequestEngine(allowed_hosts={"127.0.0.1"}, rate_limit=0) as e:
                return await e.send_request(f"http://127.0.0.1:{port}/hop", allow_redirects=True)
        finally:
            await runner.cleanup()
    r = asyncio.run(go())
    assert "out_of_scope redirect blocked" in (r["error"] or "")


def test_port_matching():
    e = RequestEngine(allowed_hosts={"t.example:8080", "any.example"})
    assert e.in_scope("http://t.example:8080/x")
    assert not e.in_scope("http://t.example:9090/x")
    assert not e.in_scope("http://t.example/x")  # 80 != 8080
    assert e.in_scope("http://any.example:1234/x")  # portsuz girdi her port


def test_scope_for_default_port_allows_scheme_upgrade_only():
    from main import SSRForcer

    s = SSRForcer(enable_oob_requests=False, allow_hosts=["extra.example:81"])
    e = RequestEngine(allowed_hosts=s._scope_for("http://t.example/a"))
    assert e.in_scope("https://t.example/a") and e.in_scope("http://t.example:80/a")
    assert not e.in_scope("http://t.example:8080/a")
    assert e.in_scope("http://extra.example:81/")
    e2 = RequestEngine(allowed_hosts=s._scope_for("http://127.0.0.1:5000/a"))
    assert e2.in_scope("http://127.0.0.1:5000/b")
    assert not e2.in_scope("http://127.0.0.1:6379/") and not e2.in_scope("https://127.0.0.1/")
