"""Remediation regression tests: per-app router, shared limiters,
error-fallback headers/leaks, session cleanup, and PWA example assets."""

from __future__ import annotations

import time
from pathlib import Path

from kind_knight_framework import database, sessions
from kind_knight_framework.app import make_app
from kind_knight_framework.auth.oauth import install as install_oauth
from kind_knight_framework.ratelimit import SQLiteRateLimiter
from kind_knight_framework.router import Router
from kind_knight_framework.web import Request, json_response

ROOT = Path(__file__).resolve().parent.parent


def make_request(**kwargs) -> Request:
    return Request(
        method=kwargs.pop("method", "GET"),
        path=kwargs.pop("path", "/"),
        query=kwargs.pop("query", {}),
        headers=kwargs.pop("headers", {}),
        cookies=kwargs.pop("cookies", {}),
        body=kwargs.pop("body", b""),
        client_host="127.0.0.1",
        scheme="http",
        **kwargs,
    )


async def test_two_apps_have_disjoint_routes(test_settings, asgi_call):
    router_a = Router()
    router_b = Router()

    @router_a.route("GET", r"/only-a")
    async def only_a(request):
        return json_response({"app": "a"})

    @router_b.route("GET", r"/only-b")
    async def only_b(request):
        return json_response({"app": "b"})

    @router_a.websocket(r"/ws-a")
    async def ws_a(ws):
        await ws.accept()
        await ws.send_text("a")

    @router_b.websocket(r"/ws-b")
    async def ws_b(ws):
        await ws.accept()
        await ws.send_text("b")

    app_a = make_app(test_settings, router=router_a, validate_sessions=False)
    app_b = make_app(test_settings, router=router_b, validate_sessions=False)

    status, body, _, _ = await asgi_call(app_a, path="/only-a")
    assert status == 200 and b'"app":"a"' in body
    status, _, _, _ = await asgi_call(app_a, path="/only-b")
    assert status == 404
    status, body, _, _ = await asgi_call(app_b, path="/only-b")
    assert status == 200 and b'"app":"b"' in body
    status, _, _, _ = await asgi_call(app_b, path="/only-a")
    assert status == 404

    # WebSocket registries are likewise per-router.
    assert [p.pattern for p, _ in router_a.ws_routes] == [r"/ws-a"]
    assert [p.pattern for p, _ in router_b.ws_routes] == [r"/ws-b"]


async def test_oauth_install_binds_to_app_router(test_settings, asgi_call):
    router = Router()
    app = make_app(test_settings, router=router, validate_sessions=False)
    install_oauth(app, prefix="/sso")
    paths = {pattern.pattern for _, pattern, _ in router.routes}
    assert r"/sso/providers" in paths
    status, body, _, _ = await asgi_call(app, path="/sso/providers")
    assert status == 200
    assert b'"known"' in body


def test_sqlite_limiter_is_shared_across_instances(test_settings):
    first = SQLiteRateLimiter()
    second = SQLiteRateLimiter()
    assert first.check("general", "ip:1.2.3.4", 1, 60) == (True, 0)
    allowed, retry_after = second.check("general", "ip:1.2.3.4", 1, 60)
    assert allowed is False
    assert retry_after >= 1
    second.reset()
    assert first.check("general", "ip:1.2.3.4", 1, 60) == (True, 0)


async def test_sqlite_limiter_via_app_config(test_settings, asgi_call):
    app = make_app(
        test_settings,
        rate_limiter=SQLiteRateLimiter(),
        validate_sessions=False,
    )
    status, _, _, _ = await asgi_call(app, path="/missing")
    assert status == 404


async def test_broken_error_handler_fallback_has_security_headers(
    test_settings, asgi_call
):
    def handler(request, exc):
        raise RuntimeError("handler exploded with secret internals")

    app = make_app(test_settings, error_handler=handler, validate_sessions=False)
    status, body, headers, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert b"Not found" in body
    assert b"secret internals" not in body
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "strict-origin-when-cross-origin"


async def test_unhandled_error_does_not_leak_details(test_settings, asgi_call):
    from kind_knight_framework import route

    @route("GET", r"/leak")
    async def leak(request):
        raise RuntimeError("database password=hunter2 at /srv/app/db.py:42")

    app = make_app(test_settings, validate_sessions=False)
    status, body, headers, _ = await asgi_call(app, path="/leak")
    assert status == 500
    assert body == b'{"detail":"Internal server error"}'
    assert b"hunter2" not in body
    assert b"Traceback" not in body
    assert headers["x-content-type-options"] == "nosniff"


async def test_async_error_handler_is_supported(test_settings, asgi_call):
    async def handler(request, exc):
        from kind_knight_framework.web import Response

        return Response(status=exc.status, body=b"async error")

    app = make_app(test_settings, error_handler=handler, validate_sessions=False)
    status, body, _, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert body == b"async error"


async def test_wrong_return_error_handler_falls_back(test_settings, asgi_call):
    def handler(request, exc):
        return "not a response"

    app = make_app(test_settings, error_handler=handler, validate_sessions=False)
    status, body, _, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert b"Not found" in body


def test_session_cleanup_expired(test_settings):
    uid = database.create_user("cleanup@example.com", "Cleanup")
    store = sessions.SessionStore()
    with database.connection() as conn:
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf, expires_at, last_seen) "
            "VALUES (?, ?, ?, ?, ?)",
            ("expired-id", uid, "csrf", int(time.time()) - 10, 0),
        )
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf, expires_at, last_seen) "
            "VALUES (?, ?, ?, ?, ?)",
            ("live-id", uid, "csrf", int(time.time()) + 3600, 0),
        )
    assert store.cleanup_expired() == 1
    assert store.list(uid)[0]["id"] == "live-id"


async def test_two_apps_isolated_databases(test_settings, asgi_call, tmp_path):
    """Regression: per-app Database objects must not share a database file."""
    from dataclasses import replace

    settings_a = replace(test_settings, database_path=tmp_path / "a.db")
    settings_b = replace(test_settings, database_path=tmp_path / "b.db")

    router_a, router_b = Router(), Router()

    def who(router):
        @router.route("GET", r"/who")
        async def handler(request):
            user = request.state["database"].get_user(1)
            return json_response({"email": user["email"] if user else None})

        return handler

    who(router_a)
    who(router_b)
    app_a = make_app(settings_a, router=router_a, validate_sessions=False)
    app_b = make_app(settings_b, router=router_b, validate_sessions=False)
    assert app_a.database is not app_b.database
    assert app_a.database.db_path != app_b.database.db_path

    app_a.database.create_user("only-a@example.com", "A")
    status, body, _, _ = await asgi_call(app_a, path="/who")
    assert status == 200 and b"only-a@example.com" in body
    status, body, _, _ = await asgi_call(app_b, path="/who")
    assert status == 200 and b"only-a@example.com" not in body
    assert b"null" in body


async def test_session_store_is_per_app(test_settings, asgi_call, tmp_path):
    """sessions.install(app) bind to that app's database, not a global."""
    from dataclasses import replace

    from kind_knight_framework import auth, sessions
    from kind_knight_framework.web import Response

    settings_a = replace(test_settings, database_path=tmp_path / "sa.db")
    settings_b = replace(test_settings, database_path=tmp_path / "sb.db")
    app_a = make_app(settings_a, validate_sessions=False)
    app_b = make_app(settings_b, validate_sessions=False)

    store_a = sessions.install(app_a)
    assert app_a.session_store is store_a
    assert app_b.session_store is None
    assert store_a.database.db_path == app_a.database.db_path

    uid = app_a.database.create_user("sess-a@example.com", "SA")
    response = Response()
    req_a = make_request(state={"session_store": store_a, "settings": settings_a})
    auth.start_session(response, uid, request=req_a)
    cookie = response.cookies[0].split(";", 1)[0]
    name, value = cookie.split("=", 1)

    # Same cookie presented to app B (no store installed): not honoured there.
    req_b = make_request(
        cookies={name: value},
        state={"session_store": None, "database": app_b.database, "settings": settings_b},
    )
    auth.load_session(req_b)
    assert req_b.session == {}

    req_a2 = make_request(
        cookies={name: value},
        state={"session_store": store_a, "database": app_a.database, "settings": settings_a},
    )
    auth.load_session(req_a2)
    assert req_a2.session["uid"] == uid


def test_trusted_proxy_client_resolution():
    from kind_knight_framework.web import Request as WebRequest

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [(b"x-forwarded-for", b"203.0.113.9, 10.0.0.1")],
        "client": ("10.0.0.2", 1234),
        "scheme": "http",
    }
    trusted = WebRequest.from_scope(scope, b"", trusted_proxies=("10.0.0.0/8",))
    assert trusted.client_host == "203.0.113.9"
    assert trusted.trusted_proxy is True

    untrusted = WebRequest.from_scope(scope, b"")
    assert untrusted.client_host == "10.0.0.2"
    assert untrusted.trusted_proxy is False


def test_cf_connecting_ip_preferred_behind_trusted_proxy():
    from kind_knight_framework.web import Request as WebRequest

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [
            (b"x-forwarded-for", b"198.51.100.7"),
            (b"cf-connecting-ip", b"203.0.113.9"),
        ],
        "client": ("127.0.0.1", 1234),
        "scheme": "https",
    }
    trusted = WebRequest.from_scope(scope, b"", trusted_proxies=("127.0.0.1",))
    assert trusted.client_host == "203.0.113.9"

    # Untrusted peers cannot spoof either header.
    untrusted = WebRequest.from_scope(scope, b"")
    assert untrusted.client_host == "127.0.0.1"
    assert untrusted.trusted_proxy is False


async def test_rate_limit_behind_trusted_proxy(test_settings, asgi_call):
    from dataclasses import replace

    limited = replace(
        test_settings,
        trusted_proxies=("127.0.0.1",),
        rate_limit_enabled=True,
        rate_limit_requests=1,
        rate_limit_window=60,
    )
    app = make_app(limited, validate_sessions=False)
    # Different forwarded clients get independent buckets.
    for forwarded in ("198.51.100.1", "198.51.100.2"):
        status, _, _, _ = await asgi_call(
            app, path="/missing", headers={"x-forwarded-for": forwarded}
        )
        assert status == 404
    # Same forwarded client again hits its own limit.
    status, body, _, _ = await asgi_call(
        app, path="/missing", headers={"x-forwarded-for": "198.51.100.1"}
    )
    assert status == 429


async def test_auth_prefix_rate_limit_tier(test_settings, asgi_call):
    from dataclasses import replace

    limited = replace(
        test_settings,
        rate_limit_enabled=True,
        rate_limit_requests=100,
        rate_limit_window=60,
        rate_limit_auth_requests=1,
        rate_limit_auth_window=60,
    )
    app = make_app(limited, auth_prefix="/sso/", validate_sessions=False)
    status, _, _, _ = await asgi_call(app, path="/sso/providers")
    assert status == 404
    status, body, _, _ = await asgi_call(app, path="/sso/providers")
    assert status == 429
    assert b"Too many requests" in body


async def test_cache_bypasses_authorization_and_no_cache(asgi_call):
    from kind_knight_framework.cache import cached

    calls = 0

    @cached(ttl=60)
    async def handler(request):
        nonlocal calls
        calls += 1
        return json_response({"n": calls})

    req = make_request(path="/priv", headers={"authorization": "Bearer token"})
    first = await handler(req)
    second = await handler(req)
    assert calls == 2
    assert first.headers["X-Cache"] == "BYPASS"
    assert second.headers["X-Cache"] == "BYPASS"

    req2 = make_request(path="/priv2", headers={"cache-control": "no-cache"})
    await handler(req2)
    await handler(req2)
    assert calls == 4


def test_security_headers_not_duplicated_by_case():
    from kind_knight_framework.security import Security, SecurityConfig

    from kind_knight_framework.web import Response as WebResponse

    resp = WebResponse(headers={"x-frame-options": "SAMEORIGIN"})
    Security(SecurityConfig()).apply(make_request(), resp)
    keys = [k for k in resp.headers if k.lower() == "x-frame-options"]
    assert keys == ["x-frame-options"]
    assert resp.headers["x-frame-options"] == "SAMEORIGIN"


def test_pwa_example_assets_exist_and_exclude_auth():
    sw = (ROOT / "examples" / "pwa" / "sw.js").read_text(encoding="utf-8")
    manifest = (ROOT / "examples" / "pwa" / "manifest.webmanifest").read_text(
        encoding="utf-8"
    )
    assert "/auth/" in sw
    assert "/api/" in sw
    assert "CACHE_VERSION" in sw
    assert '"start_url"' in manifest
    assert (ROOT / "examples" / "pwa" / "README.md").is_file()
