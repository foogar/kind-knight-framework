"""CORS, cache, templating, health, and logging tests."""

from __future__ import annotations

import logging

import pytest

from kind_knight_framework.cache import cached
from kind_knight_framework.cors import Cors, CorsConfig
from kind_knight_framework.health import Health
from kind_knight_framework.logger import RequestLogger
from kind_knight_framework.templates import TemplateEngine
from kind_knight_framework.web import Request, Response, json_response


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


def test_cors_preflight_and_actual_response():
    cors = Cors(
        CorsConfig(
            allow_origins=("https://app.test",),
            allow_credentials=True,
        )
    )
    preflight = make_request(
        method="OPTIONS",
        headers={
            "origin": "https://app.test",
            "access-control-request-method": "POST",
        },
    )
    response = cors.preflight(preflight)
    assert response is not None
    assert response.status == 204
    assert response.headers["Access-Control-Allow-Origin"] == "https://app.test"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert "X-CSRF-Token" in response.headers["Access-Control-Allow-Headers"]

    actual = json_response({"ok": True})
    cors.apply(preflight, actual)
    assert actual.headers["Access-Control-Allow-Origin"] == "https://app.test"
    assert actual.headers["Vary"] == "Origin"


def test_cors_disallowed_origin():
    cors = Cors(CorsConfig(allow_origins=("https://app.test",)))
    request = make_request(headers={"origin": "https://evil.test"})
    response = json_response({"ok": True})
    cors.apply(request, response)
    assert "Access-Control-Allow-Origin" not in response.headers


async def test_cache_hit_and_mutation_isolation():
    calls = 0

    @cached(ttl=60)
    async def handler(request: Request) -> Response:
        nonlocal calls
        calls += 1
        return json_response({"n": calls})

    request = make_request(path="/cached")
    first = await handler(request)
    first.body = b"mutated"
    second = await handler(request)
    assert calls == 1
    assert second.headers["X-Cache"] == "HIT"
    assert b'"n":1' in second.body


async def test_cache_respects_no_store():
    calls = 0

    @cached(ttl=60)
    async def handler(request: Request) -> Response:
        nonlocal calls
        calls += 1
        return json_response({"n": calls}, headers={"Cache-Control": "no-store"})

    request = make_request(path="/no-store")
    await handler(request)
    await handler(request)
    assert calls == 2


def test_template_render_injects_csrf(tmp_path):
    pytest.importorskip("jinja2")
    (tmp_path / "form.html").write_text(
        '<form>{{ csrf_field() }}</form>', encoding="utf-8"
    )
    engine = TemplateEngine(tmp_path)
    request = make_request(session={"csrf": "token-value"})
    response = engine.render("form.html", request=request)
    assert b'name="csrf"' in response.body
    assert b"token-value" in response.body


def test_health_database_check(test_settings):
    from kind_knight_framework.database import Database

    request = make_request(state={"database": Database(test_settings)})
    response = Health(check_db=True).response(request)
    assert response.status == 200
    assert b'"database":"ok"' in response.body


def test_health_database_check_without_bound_database_is_degraded():
    # No per-app database in request state: nothing trusted to check, so the
    # endpoint reports degraded instead of falling back to a global database.
    response = Health(check_db=True).response(make_request())
    assert response.status == 503
    assert b'"database":"error"' in response.body


def test_request_logger(caplog):
    request = make_request(path="/logged")
    response = Response(status=200)
    logger = RequestLogger()
    with caplog.at_level(logging.INFO, logger="kind_knight_framework"):
        logger.log(request, response, 1.5)
    assert "GET /logged" in caplog.text
    assert response.headers["X-Request-ID"] == request.state["request_id"]
