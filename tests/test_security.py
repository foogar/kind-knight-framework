"""Security headers and CSP tests."""

from __future__ import annotations

from kind_knight_framework.app import make_app
from kind_knight_framework.security import CspConfig, Security, SecurityConfig
from kind_knight_framework.web import Request, Response


def make_request(
    scheme: str = "http",
    headers: dict[str, str] | None = None,
    trusted_proxy: bool = False,
) -> Request:
    return Request(
        method="GET",
        path="/",
        query={},
        headers=headers or {},
        cookies={},
        body=b"",
        client_host="127.0.0.1",
        scheme=scheme,
        trusted_proxy=trusted_proxy,
    )


def test_baseline_headers_and_hsts_scope():
    security = Security(SecurityConfig())
    response = Response()
    security.apply(make_request(), response)
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "Permissions-Policy" in response.headers
    assert "Strict-Transport-Security" not in response.headers

    https_response = Response()
    security.apply(make_request(scheme="https"), https_response)
    assert https_response.headers["Strict-Transport-Security"].startswith(
        "max-age=31536000"
    )

    # Forwarded headers are honoured only behind a trusted proxy...
    forwarded_response = Response()
    security.apply(
        make_request(headers={"x-forwarded-proto": "https"}, trusted_proxy=True),
        forwarded_response,
    )
    assert "Strict-Transport-Security" in forwarded_response.headers

    # ...and ignored when the direct peer is not a trusted proxy.
    spoofed_response = Response()
    security.apply(
        make_request(headers={"x-forwarded-proto": "https"}), spoofed_response
    )
    assert "Strict-Transport-Security" not in spoofed_response.headers


def test_csp_nonce_and_directives():
    security = Security(
        SecurityConfig(
            csp=CspConfig(
                script_src=("'self'",),
                img_src=("'self'", "https://cdn.example"),
                connect_src=("'self'", "wss://example.test"),
                use_nonce=True,
            )
        )
    )
    request = make_request()
    security.prepare(request)
    response = Response()
    security.apply(request, response)
    policy = response.headers["Content-Security-Policy"]
    nonce = request.state["csp_nonce"]
    assert f"'nonce-{nonce}'" in policy
    assert "img-src 'self' https://cdn.example" in policy
    assert "connect-src 'self' wss://example.test" in policy


def test_raw_csp_report_only():
    security = Security(
        SecurityConfig(
            csp=CspConfig(raw_policy="default-src 'none'", report_only=True)
        )
    )
    response = Response()
    security.apply(make_request(), response)
    assert response.headers["Content-Security-Policy-Report-Only"] == "default-src 'none'"


async def test_app_applies_headers_to_error_responses(test_settings, asgi_call):
    app = make_app(test_settings, validate_sessions=False)
    status, _, headers, _ = await asgi_call(app, path="/missing")
    assert status == 404
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "content-security-policy" not in headers

    csp_app = make_app(
        test_settings,
        security=SecurityConfig(csp=CspConfig(script_src=("'self'",))),
        validate_sessions=False,
    )
    _, _, csp_headers, _ = await asgi_call(csp_app, path="/missing")
    assert "content-security-policy" in csp_headers


async def test_security_headers_on_body_too_large(test_settings, asgi_call):
    app = make_app(
        test_settings,
        max_body_bytes=1,
        validate_sessions=False,
    )
    status, body, headers, _ = await asgi_call(
        app,
        method="POST",
        path="/submit",
        body=b"xx",
    )
    assert status == 413
    assert b"Request body too large" in body
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "strict-origin-when-cross-origin"


async def test_security_can_be_disabled(test_settings, asgi_call):
    app = make_app(test_settings, security=False, validate_sessions=False)
    _, _, headers, _ = await asgi_call(app, path="/health")
    assert "x-content-type-options" not in headers
    assert "x-frame-options" not in headers
