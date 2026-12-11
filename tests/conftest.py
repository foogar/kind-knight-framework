from __future__ import annotations

from dataclasses import replace

import pytest

from kind_knight_framework import auth, config, database, ratelimit, sessions
from kind_knight_framework.cache import default_cache


@pytest.fixture
def test_settings(tmp_path):
    settings = replace(
        config.settings,
        app_dir=tmp_path,
        database_path=tmp_path / "test.db",
        session_secret="test-secret",
        session_max_age=3600,
        session_cookie_secure=False,
        dev_auth_enabled=True,
        public_base_url="https://example.test",
        rate_limit_enabled=False,
        static_dir=tmp_path / "static",
        templates_dir=tmp_path / "templates",
    )
    database.configure(settings)
    database.init_db()
    return settings


@pytest.fixture(autouse=True)
def _reset_state():
    ratelimit.limiter.reset()
    default_cache.clear()
    sessions._store = None
    auth._invalidate_epoch_cache()
    yield
    ratelimit.limiter.reset()
    default_cache.clear()
    sessions._store = None
    auth._invalidate_epoch_cache()


@pytest.fixture
def asgi_call():
    async def call(
        app,
        method: str = "GET",
        path: str = "/",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        query: bytes = b"",
    ):
        raw_headers = [
            (b"host", b"testserver"),
            (b"accept", b"application/json"),
        ]
        for key, value in (headers or {}).items():
            raw_headers.append((key.lower().encode(), value.encode()))
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "query_string": query,
            "headers": raw_headers,
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
        }
        events = [{"type": "http.request", "body": body, "more_body": False}]
        sent: list[dict] = []

        async def receive():
            if events:
                return events.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await app(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        response_body = b"".join(
            m.get("body", b"") for m in sent if m["type"] == "http.response.body"
        )
        response_headers: dict[str, str] = {}
        cookies: list[str] = []
        for key, value in start["headers"]:
            name = key.decode("latin-1")
            text = value.decode("latin-1")
            if name == "set-cookie":
                cookies.append(text)
            else:
                response_headers[name] = text
        return start["status"], response_body, response_headers, cookies

    return call
