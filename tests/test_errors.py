"""Custom error handler tests."""

from __future__ import annotations

from kind_knight_framework import Router, make_app
from kind_knight_framework.web import Response


async def test_custom_error_handler_renders_and_keeps_security_headers(
    test_settings, asgi_call
):
    def handler(request, exc):
        return Response(
            status=exc.status,
            body=f"error:{exc.status}".encode(),
            headers={"Content-Type": "text/plain"},
        )

    app = make_app(
        test_settings,
        error_handler=handler,
        validate_sessions=False,
    )
    status, body, headers, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert body == b"error:404"
    assert headers["x-frame-options"] == "DENY"
    assert headers["x-content-type-options"] == "nosniff"


async def test_error_handler_receives_unhandled_errors(test_settings, asgi_call):
    router = Router()

    @router.route("GET", r"/boom")
    async def boom(request):
        raise RuntimeError("boom")

    seen: list[int] = []

    def handler(request, exc):
        seen.append(exc.status)
        return Response(status=exc.status, body=b"custom 500")

    app = make_app(
        test_settings,
        router=router,
        error_handler=handler,
        validate_sessions=False,
    )
    status, body, _, _ = await asgi_call(app, path="/boom")
    assert status == 500
    assert body == b"custom 500"
    assert seen == [500]


async def test_broken_error_handler_falls_back_to_json(test_settings, asgi_call):
    def handler(request, exc):
        raise RuntimeError("handler failed")

    app = make_app(
        test_settings,
        error_handler=handler,
        validate_sessions=False,
    )
    status, body, headers, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert b"Not found" in body
    assert headers["content-type"].startswith("application/json")
