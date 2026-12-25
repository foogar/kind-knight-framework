"""Core router, pipeline, static, and WebSocket tests."""

from __future__ import annotations

import pytest

from kind_knight_framework.app import make_app
from kind_knight_framework.router import Router
from kind_knight_framework.web import HTTPError, Request, Response, json_response


def make_request(method: str = "GET", path: str = "/", **kwargs) -> Request:
    return Request(
        method=method,
        path=path,
        query=kwargs.pop("query", {}),
        headers=kwargs.pop("headers", {}),
        cookies=kwargs.pop("cookies", {}),
        body=kwargs.pop("body", b""),
        client_host="127.0.0.1",
        scheme="http",
        **kwargs,
    )


async def test_route_dispatch():
    router = Router()

    @router.route("GET", r"/hello")
    async def hello(request: Request) -> Response:
        return Response(body=b"Hello")

    response = await router.dispatch(make_request(path="/hello"))
    assert response.status == 200
    assert response.body == b"Hello"


async def test_route_path_params_and_405():
    router = Router()

    @router.route("GET", r"/items/(?P<item_id>\d+)")
    async def item(request: Request) -> Response:
        return json_response({"id": request.params["item_id"]})

    response = await router.dispatch(make_request(path="/items/42"))
    assert response.status == 200
    assert response.body == b'{"id":"42"}'

    with pytest.raises(HTTPError) as exc:
        await router.dispatch(make_request(method="POST", path="/items/42"))
    assert exc.value.status == 405
    assert exc.value.headers["Allow"] == "GET, HEAD"


async def test_head_clears_body():
    router = Router()

    @router.route("GET", r"/thing")
    async def thing(request: Request) -> Response:
        return Response(body=b"abcdef")

    response = await router.dispatch(make_request(method="HEAD", path="/thing"))
    assert response.status == 200
    assert response.body == b""
    assert response.headers["Content-Length"] == "6"


async def test_websocket_dispatch():
    router = Router()

    @router.websocket(r"/ws/(?P<room>\w+)")
    async def handler(ws):
        await ws.accept()
        await ws.send_json({"room": ws.params["room"]})

    sent: list[dict] = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "websocket",
        "path": "/ws/lobby",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 1),
    }
    await router.websocket_dispatch(scope, receive, send)
    assert sent[0]["type"] == "websocket.accept"
    assert sent[1]["text"] == '{"room":"lobby"}'


async def test_app_health_and_404(test_settings, asgi_call):
    app = make_app(test_settings, validate_sessions=False)
    status, body, headers, _ = await asgi_call(app, path="/health")
    assert status == 200
    assert b'"status":"ok"' in body

    status, body, headers, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert b"Not found" in body
    assert headers["content-type"].startswith("application/json")


async def test_app_static(test_settings, asgi_call, tmp_path):
    static_dir = tmp_path / "public"
    static_dir.mkdir()
    (static_dir / "hello.txt").write_text("hello static", encoding="utf-8")
    app = make_app(
        test_settings,
        static_dir=static_dir,
        validate_sessions=False,
    )
    status, body, headers, _ = await asgi_call(app, path="/static/hello.txt")
    assert status == 200
    assert body == b"hello static"
    etag = headers["etag"]

    status, body, _, _ = await asgi_call(
        app, path="/static/hello.txt", headers={"if-none-match": etag}
    )
    assert status == 304
    assert body == b""


async def test_app_session_and_csrf(test_settings, asgi_call):
    from kind_knight_framework import auth, database

    router = Router()

    @router.route("GET", r"/me")
    async def me(request: Request) -> Response:
        return json_response({"uid": request.session.get("uid")})

    @router.route("POST", r"/action")
    async def action(request: Request) -> Response:
        auth.require_csrf(request)
        return json_response({"ok": True})

    uid = database.Database(test_settings).create_user("session@example.com", "Session")
    session_response = Response()
    auth.start_session(session_response, uid, config=test_settings)
    raw_cookie = session_response.cookies[0].split(";", 1)[0]
    name, value = raw_cookie.split("=", 1)
    csrf = auth.unsign_json(value, config=test_settings)["csrf"]

    app = make_app(test_settings, router=router, validate_sessions=True)
    status, body, _, _ = await asgi_call(
        app, path="/me", headers={"cookie": f"{name}={value}"}
    )
    assert status == 200
    assert body == f'{{"uid":{uid}}}'.encode()

    status, _, _, _ = await asgi_call(
        app,
        method="POST",
        path="/action",
        headers={"cookie": f"{name}={value}", "x-csrf-token": csrf},
    )
    assert status == 200


async def test_app_rate_limit(test_settings, asgi_call):
    from dataclasses import replace

    limited = replace(
        test_settings,
        rate_limit_enabled=True,
        rate_limit_requests=1,
        rate_limit_window=60,
    )
    app = make_app(limited, validate_sessions=False)
    status, _, _, _ = await asgi_call(app, path="/missing")
    assert status == 404
    status, body, _, _ = await asgi_call(app, path="/missing")
    assert status == 429
    assert b"Too many requests" in body
