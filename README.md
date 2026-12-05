# Kind Knight Framework

A minimal, framework-like foundation extracted from the original **Checklist** web-app. It bundles a tiny ASGI router, static file serving, signed-cookie sessions and CSRF helpers, an in-memory rate limiter, SQLite utilities, and a small application pipeline while deliberately staying framework-agnostic.

## Quick start

```bash
git clone https://github.com/foogar/kind-knight-framework.git
cd kind-knight-framework

# install as a local editable package
pip install -e .
```

```python
# myapp/main.py
from kind_knight_framework import Request, Response, json_response, make_app, route


@route("GET", r"/hello")
async def hello(request: Request) -> Response:
    return json_response({"msg": "hello"})


app = make_app()
```

```bash
# SESSION_SECRET is required in production; DEV_AUTH_ENABLED=1 is for local use.
export SESSION_SECRET="replace-with-a-long-random-value"
uvicorn myapp:app
```

`make_app()` wires together body reading, session loading, rate limiting, static files (`/static/...`), the health check (`/health`), error responses, and the router. CORS and request logging are enabled when configured. Pass a `Settings` object (or keyword arguments) to customise it.

## Features

- **Router** – decorator-based HTTP routing, path parameters, 405 responses, and a small WebSocket router.
- **Static** – serve files from the app's `static` directory with ETag support and in-memory caching.
- **Auth** – signed-cookie sessions, CSRF validation (header, form field, or JSON field), and epoch-based revocation.
- **Rate limit** – sliding-window per-user/IP limiter.
- **SQLite** – connection helpers, pragma settings, schema migrations, users, and OAuth account storage.
- **Web primitives** – `Request`, `Response`, `HTTPError`, `json_response`, etc.

## Configuration

Settings come from environment variables (a `.env` in the app directory is also read). The most useful ones:

| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | HMAC key for session cookies. Required in production; at least 32 characters and not a known placeholder. |
| `SESSION_COOKIE_NAME` | Override the session cookie name (default `kk_session`, or `__Host-kk_session` when secure). |
| `DATABASE_PATH` | SQLite file (default: `app.db` in the app directory). |
| `PUBLIC_BASE_URL` | Absolute base URL used for OAuth redirects. |
| `SESSION_COOKIE_SECURE` | Set to `1` behind HTTPS. |
| `SESSION_COOKIE_SAMESITE` | `Lax` (default), `Strict`, or `None` for credentialed cross-site apps. |
| `SESSION_MAX_AGE` | Session lifetime in seconds (default 14 days). |
| `RATE_LIMIT_ENABLED`, `RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW` | Rate-limit controls. |
| `STATIC_DIR`, `TEMPLATES_DIR` | App-relative asset directories. |
| `CSP_ENABLED` | Enable a default CSP (`default-src 'self'`); off by default. |
| `CSP_POLICY` | Raw CSP string; overrides `CSP_ENABLED`. |
| `CSP_REPORT_ONLY` | Emit `Content-Security-Policy-Report-Only`. |
| `CSP_NONCE` | Add a per-request nonce to `script-src`. |
| `HSTS_ENABLED` | Emit HSTS over HTTPS (default on). |
| `HSTS_MAX_AGE`, `HSTS_INCLUDE_SUBDOMAINS`, `HSTS_PRELOAD` | HSTS tuning. |
| `FRAME_OPTIONS` | `X-Frame-Options` value (default `DENY`). |

## Optional features

Only features with third-party dependencies need an extra. Optional modules are imported on demand; if a dependency is missing you get a clear error when the feature is used.

| Feature | Extra | Usage |
|---|---|---|
| OAuth (Google, GitHub, Facebook, Azure) | `oauth` (`pip install .[oauth]`) | See below. |
| OIDC `id_token` verification | `oauth-oidc` (`pip install .[oauth-oidc]`) | `provider.verify_id_token(token, nonce=...)` |
| Templating (Jinja2) | `templating` (`pip install .[templating]`) | `TemplateEngine(...).render("page.html", request=request)` |
| WebSocket support | none (server-provided) | `@websocket(r"/ws")`; uvicorn handles the transport. |
| Security headers / CSP | none | On by default; configure `SecurityConfig`/`CspConfig`. |
| CORS | none | `make_app(cors=CorsConfig.from_env())` |
| Response caching | none | `@cached(ttl=60)` |
| Logging hooks | none | `make_app(request_logger=RequestLogger())` |
| Health check | none | Enabled by default; `make_app(health=False)` to disable. |
| Server-side sessions | none | `sessions.install(app)` for per-device revocation. |

### OAuth

```bash
pip install .[oauth]
export OAUTH_GOOGLE_CLIENT_ID="..."
export OAUTH_GOOGLE_CLIENT_SECRET="..."
export OAUTH_FACEBOOK_CLIENT_ID="..."
export OAUTH_FACEBOOK_CLIENT_SECRET="..."
export PUBLIC_BASE_URL="https://example.com"
```

```python
from kind_knight_framework import make_app
from kind_knight_framework.auth.oauth import install as install_oauth

app = make_app()
install_oauth(app)  # registers /auth/<provider>/login and callback routes
```

Provider accounts are stored separately from app users, so signing in with Google and later linking Facebook lands on the same account and the same data. Linking is explicit (`/auth/<provider>/login?link=1` while signed in) or automatic when a trusted provider asserts a verified email. Configure per-provider trust with `OAUTH_<PROVIDER>_TRUST_EMAIL=1`; verified-email auto-linking is on for Google and Azure and off for GitHub and Facebook by default. Facebook has no verification flag of its own, so enabling `OAUTH_FACEBOOK_TRUST_EMAIL=1` is an explicit policy decision to treat its email as trusted for linking.

Facebook's Graph API versions expire, so the provider builds its endpoints from a supported version (currently `v27.0`). Set `OAUTH_FACEBOOK_API_VERSION` to move to a newer version before Meta removes the default one.

Pass `next` to return to a local path after login, e.g.
`/auth/google/login?next=/join/<token>`. The value is kept in a short-lived
signed cookie and only local absolute paths are accepted, so it cannot become an
open redirect.

Optional OIDC `id_token` verification is available through the `oauth-oidc` extra.

### WebSockets

```python
from kind_knight_framework import websocket

@websocket(r"/ws/(?P<room>\w+)")
async def room(ws):
    await ws.accept()
    await ws.send_json({"room": ws.params["room"]})
```

### Templates and CSRF

```python
from kind_knight_framework.templates import TemplateEngine

templates = TemplateEngine("templates")

@route("GET", r"/form")
async def form(request):
    return templates.render("form.html", request=request)
```

`csrf_field()` is available inside templates and renders a hidden input using the session token. `require_csrf(request)` accepts the token from `X-CSRF-Token`, a form field, or a JSON field, and also rejects browser requests whose `Origin` or `Sec-Fetch-Site` indicates another site. For a credentialed CORS client, pass the allowed origins:
`require_csrf(request, allowed_origins=("https://app.example",))`.

### Error handlers

`make_app(error_handler=...)` lets an app render its own error page while leaving API errors as JSON. The handler receives the request and the `HTTPError`:

```python
from html import escape

from kind_knight_framework import HTTPError, Request, Response, make_app

def errors(request: Request, exc: HTTPError):
    if request.path.startswith("/api/"):
        from kind_knight_framework import json_response
        return json_response({"detail": exc.detail}, status=exc.status)
    return Response(
        status=exc.status,
        body=f"<h1>{exc.status}</h1><p>{escape(exc.detail)}</p>".encode(),
        headers={"Content-Type": "text/html; charset=utf-8"},
    )

app = make_app(error_handler=errors)
```

Unhandled exceptions also reach the handler as a `500`. If the handler itself
raises, the framework logs it and falls back to the JSON error response.

### Application migrations

The framework owns `PRAGMA user_version` up to `SCHEMA_VERSION`; applications can
add numbered migrations above it. Each runs once, in its own transaction:

```python
from kind_knight_framework import make_app

def migrate_6(conn):
    conn.execute("ALTER TABLE things ADD COLUMN colour TEXT")

app = make_app(migrations={6: migrate_6})
```

Keys must be integers above `SCHEMA_VERSION`, and re-running `make_app` will not
replay a migration whose version is already stored.

### CORS

```python
from kind_knight_framework import make_app
from kind_knight_framework.cors import CorsConfig

app = make_app(cors=CorsConfig(allow_origins=("https://app.example",), allow_credentials=True))
```

### Security headers and CSP

Baseline headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP) are applied to every response by default. HSTS is emitted only for HTTPS requests. Disable them with `make_app(security=False)`.

CSP is opt-in because it is app-specific:

```python
from kind_knight_framework import make_app
from kind_knight_framework.security import CspConfig, SecurityConfig

app = make_app(
    security=SecurityConfig(
        csp=CspConfig(
            script_src=("'self'",),
            img_src=("'self'", "https://*.googleusercontent.com"),
            connect_src=("'self'", "wss://example.com"),
            use_nonce=True,
        )
    )
)
```

With `use_nonce=True`, `request.state["csp_nonce"]` is available before handlers run; `TemplateEngine` also exposes it as `csp_nonce` in template context. Set `CSP_POLICY` to use an existing raw policy instead, and `CSP_REPORT_ONLY=1` to roll out without enforcing.

## Versioning

Versions follow SemVer-shaped numbers with PEP 440 pre-release suffixes:

- `0.3.0a1` — alpha/testing
- `0.3.0b1` — beta
- `0.3.0rc1` — release candidate
- `0.3.0` — stable
- `0.3.1` — patch
- `0.4.0` — next minor feature set

The single source of truth is `kind_knight_framework/_version.py`; `pyproject.toml` reads it dynamically. Testers can install pre-releases with:

```bash
pip install --pre kind-knight-framework==0.3.0a2
```

## Extending

Add your own modules (database models, business logic, routes) on top of this foundation. The framework stays lightweight so you can also drop in any async framework if you prefer.

## License

MIT – see the LICENSE file in this repository for details.
