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
    db = database.Database(test_settings)
    first = SQLiteRateLimiter(database=db)
    second = SQLiteRateLimiter(database=db)
    assert first.check("general", "ip:1.2.3.4", 1, 60) == (True, 0)
    allowed, retry_after = second.check("general", "ip:1.2.3.4", 1, 60)
    assert allowed is False
    assert retry_after >= 1
    second.reset()
    assert first.check("general", "ip:1.2.3.4", 1, 60) == (True, 0)


async def test_sqlite_limiter_via_app_config(test_settings, asgi_call):
    app = make_app(
        test_settings,
        rate_limiter=SQLiteRateLimiter(database=database.Database(test_settings)),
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
    router = Router()

    @router.route("GET", r"/leak")
    async def leak(request):
        raise RuntimeError("database password=hunter2 at /srv/app/db.py:42")

    app = make_app(test_settings, router=router, validate_sessions=False)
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
    db = database.Database(test_settings)
    uid = db.create_user("cleanup@example.com", "Cleanup")
    store = sessions.SessionStore(database=db)
    with db.connection() as conn:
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
    app_a.ensure_initialized()
    app_b.ensure_initialized()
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
    app_a.ensure_initialized()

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

    # Remote cloudflared host: exact-IP trust for a non-loopback peer.
    remote_scope = {
        **scope,
        "client": ("10.12.0.5", 4444),
        "headers": [(b"cf-connecting-ip", b"198.51.100.23")],
    }
    remote = WebRequest.from_scope(remote_scope, b"", trusted_proxies=("10.12.0.5",))
    assert remote.client_host == "198.51.100.23"
    assert remote.trusted_proxy is True
    wrong_host = WebRequest.from_scope(remote_scope, b"", trusted_proxies=("10.12.0.6",))
    assert wrong_host.client_host == "10.12.0.5"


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


def test_env_precedence_package_then_app(tmp_path, monkeypatch):
    from kind_knight_framework.config import load_env_file

    monkeypatch.delenv("KK_TEST_KEY", raising=False)
    monkeypatch.delenv("KK_REAL_KEY", raising=False)
    (tmp_path / "pkg.env").write_text("KK_TEST_KEY=package\n", encoding="utf-8")
    (tmp_path / "app.env").write_text(
        "KK_TEST_KEY=app\nKK_REAL_KEY=from-app-file\n", encoding="utf-8"
    )
    import os

    os.environ["KK_REAL_KEY"] = "real-env"  # real env must win over files
    pkg_keys = load_env_file(tmp_path / "pkg.env")
    load_env_file(tmp_path / "app.env", override_keys=pkg_keys)
    assert os.environ["KK_TEST_KEY"] == "app"
    assert os.environ["KK_REAL_KEY"] == "real-env"


def test_sqlite_limiter_global_sweep(test_settings):
    from kind_knight_framework import database as dbmod

    db = dbmod.Database(test_settings)
    limiter = SQLiteRateLimiter(database=db)
    limiter.check("general", "ip:old", 5, 60)
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO rate_limit_events (tier, bucket_key, ts) VALUES (?, ?, ?)",
            ("general", "ip:stale", time.time() - 10000),
        )
    limiter._last_sweep = time.monotonic() - 10_000  # force sweep on next check
    limiter.check("general", "ip:new", 5, 60)
    with db.connection() as conn:
        stale = conn.execute(
            "SELECT COUNT(*) AS n FROM rate_limit_events WHERE bucket_key = 'ip:stale'"
        ).fetchone()["n"]
    assert stale == 0


async def test_websocket_origin_checked(test_settings):
    from kind_knight_framework.router import Router as _Router

    router = _Router()
    accepted = []

    @router.websocket(r"/ws")
    async def handler(ws):
        accepted.append(True)
        await ws.accept()

    sent: list[dict] = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "websocket",
        "path": "/ws",
        "query_string": b"",
        "headers": [(b"host", b"example.test"), (b"origin", b"https://evil.test")],
        "client": ("127.0.0.1", 1),
    }
    await router.websocket_dispatch(scope, receive, send)
    assert accepted == []
    assert sent and sent[0]["type"] == "websocket.close"


async def test_route_handler_contract():
    import pytest

    from kind_knight_framework.router import Router as _Router
    from kind_knight_framework.web import HTTPError as _HTTPError

    router = _Router()

    @router.route("GET", r"/none")
    async def none_handler(request):
        return None

    @router.route("GET", r"/sync")
    def sync_handler(request):
        return json_response({"ok": True})

    with pytest.raises(_HTTPError) as exc:
        await router.dispatch(make_request(path="/none"))
    assert exc.value.status == 500

    response = await router.dispatch(make_request(path="/sync"))
    assert response.status == 200


def test_epoch_cache_hits_db_once(test_settings, monkeypatch):
    from dataclasses import replace

    from kind_knight_framework import auth, database

    settings = replace(test_settings, session_epoch_cache_ttl=60)
    db = database.Database(settings)
    uid = db.create_user("cache@example.com", "Cache")
    response = make_request(state={"settings": settings, "database": db})
    from kind_knight_framework.web import Response as _Resp

    start_resp = _Resp()
    auth.start_session(start_resp, uid, config=settings)
    cookie = start_resp.cookies[0].split(";", 1)[0]
    name, value = cookie.split("=", 1)

    calls = {"n": 0}
    original = db.session_epoch

    def counting(user_id):
        calls["n"] += 1
        return original(user_id)

    monkeypatch.setattr(db, "session_epoch", counting)
    auth._invalidate_epoch_cache()
    for _ in range(3):
        req = make_request(
            cookies={name: value},
            state={"settings": settings, "database": db},
        )
        auth.load_session(req)
        assert req.session["uid"] == uid
    assert calls["n"] == 1


def test_static_range_requests(tmp_path):
    from kind_knight_framework.static import serve_static

    (tmp_path / "data.txt").write_text("0123456789", encoding="utf-8")
    req = make_request(path="/static/data.txt", headers={"range": "bytes=2-5"})
    resp = serve_static(req, "data.txt", base_dir=tmp_path)
    assert resp.status == 206
    assert resp.body == b"2345"
    assert resp.headers["Content-Range"] == "bytes 2-5/10"
    assert resp.headers["Accept-Ranges"] == "bytes"

    suffix_req = make_request(path="/static/data.txt", headers={"range": "bytes=-3"})
    resp = serve_static(suffix_req, "data.txt", base_dir=tmp_path)
    assert resp.status == 206 and resp.body == b"789"

    bad_req = make_request(path="/static/data.txt", headers={"range": "bytes=50-60"})
    resp = serve_static(bad_req, "data.txt", base_dir=tmp_path)
    assert resp.status == 416
    assert resp.headers["Content-Range"] == "bytes */10"


async def test_lifespan_hooks_and_gzip(test_settings, asgi_call):
    import gzip as _gzip

    events: list[str] = []
    router = Router()

    @router.route("GET", r"/big")
    async def big(request):
        return json_response({"data": "x" * 5000})

    def on_start(app):
        events.append("start")

    async def on_stop(app):
        events.append("stop")

    app = make_app(
        test_settings,
        router=router,
        on_startup=[on_start],
        on_shutdown=[on_stop],
        gzip=True,
        gzip_min_bytes=100,
        validate_sessions=False,
    )
    from kind_knight_framework.testing import TestClient

    async with TestClient(app) as client:
        assert events == ["start"]
        res = await client.get("/big", headers={"accept-encoding": "gzip"})
        assert res.status == 200
        assert res.headers["content-encoding"] == "gzip"
        assert "accept-encoding" in res.headers["vary"].lower()
        assert _gzip.decompress(res.body) == b'{"data":"' + b"x" * 5000 + b'"}'
        # gzip refused via q=0
        res = await client.get("/big", headers={"accept-encoding": "gzip;q=0"})
        assert "content-encoding" not in res.headers
    assert events == ["start", "stop"]


async def test_gzip_disabled_by_default(test_settings, asgi_call):
    router = Router()

    @router.route("GET", r"/big")
    async def big(request):
        return json_response({"data": "y" * 5000})

    app = make_app(test_settings, router=router, validate_sessions=False)
    status, body, headers, _ = await asgi_call(
        app, path="/big", headers={"accept-encoding": "gzip"}
    )
    assert status == 200
    assert "content-encoding" not in headers
    assert len(body) > 1000


def test_secret_rotation_grace(test_settings):
    from dataclasses import replace

    from kind_knight_framework import auth

    old = replace(test_settings, session_secret="old-secret-value-0123456789abcd")
    token = auth.sign_json({"uid": 7}, config=old)
    rotated = replace(
        test_settings,
        session_secret="new-secret-value-0123456789abcd",
        session_secrets_previous=("old-secret-value-0123456789abcd",),
    )
    assert auth.unsign_json(token, config=rotated) == {"uid": 7}
    # Current-only config rejects the old token; tampering still fails.
    current_only = replace(test_settings, session_secret="new-secret-value-0123456789abcd")
    assert auth.unsign_json(token, config=current_only) is None
    assert auth.unsign_json(token + "x", config=rotated) is None


def test_global_router_shim_removed():
    import kind_knight_framework as kkf
    import kind_knight_framework.router as router_mod

    for name in ("route", "websocket", "dispatch", "websocket_dispatch", "clear_routes"):
        assert not hasattr(router_mod, name), name
        assert not hasattr(kkf, name), name


def test_deployment_snippets_exist():
    base = ROOT / "examples" / "deployment"
    for name in ("Dockerfile", "docker-compose.yml", "kind-knight.service", "cloudflared-config.yml", "README.md"):
        assert (base / name).is_file(), name
    compose = (base / "docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1:8000:8000" in compose
    assert "TRUSTED_PROXIES" in compose


def test_legacy_database_helpers_warn(test_settings):
    import pytest

    with pytest.warns(DeprecationWarning, match="deprecated"):
        database.configure(test_settings)
    with pytest.warns(DeprecationWarning, match="deprecated"):
        db = database.default_database()
    db.init_db()  # instance methods do not warn
    with pytest.warns(DeprecationWarning, match="deprecated"):
        assert database.get_user(9999) is None


def test_response_cache_is_per_app(test_settings):
    from kind_knight_framework.cache import default_cache, install

    app_a = make_app(test_settings, validate_sessions=False)
    app_b = make_app(test_settings, validate_sessions=False)
    assert app_a.response_cache is not app_b.response_cache
    assert app_a.response_cache is not default_cache
    # install() gives the app a fresh cache, not the shared singleton.
    store = install(app_a)
    assert app_a.response_cache is store
    assert store is not default_cache
    assert install(app_a) is not store


def test_ratelimit_check_without_app_limiter_warns(test_settings):
    import pytest
    from dataclasses import replace

    from kind_knight_framework import ratelimit

    settings = replace(test_settings, rate_limit_enabled=True)
    ratelimit.limiter.reset()
    request = make_request(state={"settings": settings})
    with pytest.warns(DeprecationWarning, match="rate_limiter"):
        assert ratelimit.check(request) is None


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
