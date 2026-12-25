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
from kind_knight_framework import Request, Response, Router, json_response, make_app

router = Router()


@router.route("GET", r"/hello")
async def hello(request: Request) -> Response:
    return json_response({"msg": "hello"})


app = make_app(router=router)
```

> Each app owns an explicit `Router`, so multiple apps in one process stay
> isolated instead of sharing a global registry. (The legacy module-level
> `@route`/`@websocket` globals were removed in 0.5.0.)

```bash
# SESSION_SECRET is required in production; DEV_AUTH_ENABLED=1 is for local use.
export SESSION_SECRET="replace-with-a-long-random-value"
uvicorn myapp:app
```

`make_app()` wires together body reading, session loading, rate limiting, static files (`/static/...`), the health check (`/health`), error responses, and the router. CORS, request logging, and gzip compression are enabled when configured (`make_app(gzip=True)` / `GZIP_ENABLED=1`). Register lifespan callbacks with `on_startup=[...]` / `on_shutdown=[...]` (sync or async, each receives the app; shutdown hooks run in reverse order). Pass a `Settings` object (or keyword arguments) to customise it.

## Features

- **Router** – per-app `Router` with decorator-based HTTP routing, path parameters, 405 responses, and WebSocket support.
- **Static** – serve files from the app's `static` directory with ETag support, single-range (`Range`) responses, and in-memory caching.
- **Auth** – signed-cookie sessions, CSRF validation (header, form field, or JSON field), and epoch-based revocation.
- **Rate limit** – sliding-window per-user/IP limiter.
- **SQLite** – connection helpers, pragma settings, schema migrations, users, and OAuth account storage.
- **Web primitives** – `Request`, `Response`, `HTTPError`, `json_response`, etc.

## Configuration

Settings come from environment variables (a `.env` in the app directory is also read). The most useful ones:

| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | HMAC key for session cookies. Required in production; at least 32 characters and not a known placeholder. |
| `SESSION_SECRET_PREVIOUS` | Comma-separated old secrets accepted during rotation grace (new cookies always sign with `SESSION_SECRET`). |
| `GZIP_ENABLED`, `GZIP_MIN_BYTES` | gzip response compression (off by default; minimum body size, default 1024). |
| `SESSION_COOKIE_NAME` | Override the session cookie name (default `kk_session`, or `__Host-kk_session` when secure). |
| `DATABASE_PATH` | SQLite file (default: `app.db` in the app directory). |
| `PUBLIC_BASE_URL` | Absolute base URL used for OAuth redirects. |
| `SESSION_COOKIE_SECURE` | Set to `1` behind HTTPS. |
| `SESSION_COOKIE_SAMESITE` | `Lax` (default), `Strict`, or `None` for credentialed cross-site apps. |
| `SESSION_MAX_AGE` | Session lifetime in seconds (default 14 days). |
| `RATE_LIMIT_ENABLED`, `RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW` | Rate-limit controls. |
| `RATE_LIMIT_BACKEND` | `memory` (default, per-process) or `sqlite` (shared counters for multi-worker on one host). |
| `TRUSTED_PROXIES` | Comma-separated proxy IPs/CIDRs whose `X-Forwarded-*` headers are trusted (client IP, scheme, host). Empty = trust none. |
| `SESSION_EPOCH_CACHE_SECONDS` | How long session-epoch lookups are cached in-process (default 5; 0 disables). Revocation still applies immediately in-process and within the TTL elsewhere. |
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
| WebSocket support | none (server-provided) | `@router.websocket(r"/ws")`; uvicorn handles the transport. |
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

Provider accounts are stored separately from app users, so signing in with Google and later linking Facebook lands on the same account and the same data. Linking is explicit (`/auth/<provider>/login?link=1` while signed in) or automatic when a trusted provider asserts a verified email. Configure per-provider trust with `OAUTH_<PROVIDER>_TRUST_EMAIL=1`; verified-email auto-linking is on for Google and Azure and off for GitHub and Facebook by default.

> **Facebook caveat:** Facebook exposes no email-verification flag, so its email is never treated as provider-verified. Setting `OAUTH_FACEBOOK_ALLOW_UNVERIFIED_EMAIL_LINKING=1` explicitly opts into linking by that *unverified* email — if the address later changes or was never verified, another Facebook identity must not silently inherit an existing account. (The legacy `OAUTH_FACEBOOK_TRUST_EMAIL` alias was removed in 0.6.0; it no longer enables this.) Keep it off unless you explicitly accept that risk; a startup warning is logged when it is enabled. Prefer explicit linking (`?link=1` while signed in) instead.

Facebook's Graph API versions expire, so the provider builds its endpoints from a supported version (currently `v27.0`). Set `OAUTH_FACEBOOK_API_VERSION` to move to a newer version before Meta removes the default one.

Pass `next` to return to a local path after login, e.g.
`/auth/google/login?next=/join/<token>`. The value is kept in a short-lived
signed cookie and only local absolute paths are accepted, so it cannot become an
open redirect.

Optional OIDC `id_token` verification is available through the `oauth-oidc` extra (JWKS clients are cached per endpoint).

After login/logout/unlink the app redirects to `oauth_home` (default `/`, set via `make_app(oauth_home="/app")` or `install_oauth(app, home="/app")`), unless a validated local `next` path was supplied.

### WebSockets

```python
from kind_knight_framework import Router

router = Router()

@router.websocket(r"/ws/(?P<room>\w+)")
async def room(ws):
    await ws.accept()
    await ws.send_json({"room": ws.params["room"]})
```

### Templates and CSRF

```python
from kind_knight_framework.templates import TemplateEngine

templates = TemplateEngine("templates")

@router.route("GET", r"/form")
async def form(request):
    return templates.render("form.html", request=request)
```

`csrf_field()` is available inside templates and renders a hidden input using the session token. `require_csrf(request)` accepts the token from `X-CSRF-Token`, a form field (including `multipart/form-data` fields), or a JSON field, and also rejects browser requests whose `Origin` or `Sec-Fetch-Site` indicates another site. For a credentialed CORS client, pass the allowed origins:
`require_csrf(request, allowed_origins=("https://app.example",))`.

File uploads: `request.multipart()` returns `(fields, files)` where each file is an `UploadedFile(filename, content_type, body)`; `request.form()` returns just the text fields for urlencoded and multipart bodies. Bodies are buffered subject to `make_app(max_body_bytes=…)` (default 1 MiB) — raise it deliberately for upload endpoints.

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

Unhandled exceptions also reach the handler as a `500`. The handler may be a
plain function or `async def`, and must return a `Response`. If the handler
itself raises (or returns something else), the framework logs the failure
server-side and falls back to the JSON error response — still with the
baseline security headers applied. Error response bodies never contain
tracebacks or internal exception details; a generic `500` detail is used for
unhandled exceptions, and `HTTPError.detail` is treated as client-visible —
do not put secrets or internal paths in it.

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

### PWA pairing (backend vs. frontend)

This package is the **backend**. A Progressive Web App also needs frontend
pieces it deliberately does not generate: a Web App Manifest, icons, a
service worker, and client-side offline storage/sync. Pair it with static
PWA assets from your app (or a separate frontend build) rather than expecting
the Python framework alone to provide them. See `examples/pwa/` for a
copyable starting point: manifest, service worker, and registration snippet.

Key constraints to get right in your app:

- Serve the service worker from the **site root** (`/sw.js`); one under
  `/static/sw.js` can only control `/static/`.
- Never cache `/auth/*`, authenticated HTML, or sensitive API responses in
  the service worker; bump the SW cache version on every deployment.
- Offline writes belong in a client-side outbox (e.g. IndexedDB) replayed
  with idempotency keys — conflict policy is app-specific.

### Deployment topology and shared state

The default deployment is **one worker process + a local SQLite file**,
which suits the lightweight apps this framework targets.

- **Rate limiting** defaults to an in-memory backend: per-process, so with
  `uvicorn --workers N` the effective limit is roughly *configured × N* and
  windows reset on restart. For multi-worker deployments on one host, set
  `RATE_LIMIT_BACKEND=sqlite` (or pass `rate_limiter=SQLiteRateLimiter()` to
  `make_app`) to share counters through the database. Neither backend shares
  state across hosts; high-traffic multi-host apps should put a shared store
  (e.g. Redis) in front and treat these limits as a backstop. The strict
  auth tier applies under `auth_prefix` (default `/auth/`; OAuth `install()`
  sets it from its mount prefix).
- **Reverse proxies:** rate limiting keys on the direct peer by default, so
  behind a proxy everyone shares the proxy's bucket. Set
  `TRUSTED_PROXIES=10.0.0.0/8,…` (or run uvicorn with `--proxy-headers`) so
  `X-Forwarded-For` client IPs are used. Forwarded proto/host headers are
  honoured *only* from trusted proxies; otherwise they are ignored, so
  clients cannot spoof scheme/host.
- **Cloudflare Tunnel:** `cloudflared` runs on the same host and forwards
  requests to the app from loopback, so without proxy trust every visitor
  looks like `127.0.0.1`. Bind the app to loopback only and trust just the
  local helper:

  ```env
  SESSION_COOKIE_SECURE=1
  PUBLIC_BASE_URL=https://your-hostname.example
  TRUSTED_PROXIES=127.0.0.1,::1
  ```

  ```bash
  uvicorn myapp:app --host 127.0.0.1 --port 8000  # tunnel is the only ingress
  ```

  That trust is safe only because the origin port is loopback-only — never
  use a trust-all value such as `0.0.0.0/0`. Prefer `TRUSTED_PROXIES` over
  also enabling uvicorn `--proxy-headers` (pick one mechanism). When the
  peer is trusted, the client IP prefers Cloudflare's `CF-Connecting-IP`
  header and falls back to `X-Forwarded-For`; verify in request logs that
  real visitor IPs appear instead of `127.0.0.1`.

  If `cloudflared` runs on a **different host** from the app, the trusted
  peer is that host instead of loopback: bind the app to its private/LAN
  interface, point the tunnel ingress at it
  (`service: http://<origin-private-ip>:8000`), set
  `TRUSTED_PROXIES=<cloudflared-host-ip>` (list every connector host if you
  run replicas), and firewall the origin port so only the cloudflared host
  can reach it. Prefer an exact host IP (static/reserved) over a broad CIDR:
  anything in a trusted range could otherwise spoof forwarded headers and
  bypass IP-based rate limiting. A private network/VPN between the two
  hosts is ideal.
- **Response cache:** `@cached` bypasses `Authorization` requests and
  requests with `Cache-Control: no-cache/no-store`, and never stores
  `private`/`no-store` responses — keep bearer-token endpoints out of the
  shared cache bucket.
- **Signed-cookie sessions** (default) are multi-worker safe as long as all
  workers share `SESSION_SECRET` and the same database (epoch revocation is
  checked against SQLite). To rotate the secret without logging everyone
  out: set the new `SESSION_SECRET` and the old one in
  `SESSION_SECRET_PREVIOUS`, deploy, wait for old cookies to age out
  (at most `SESSION_MAX_AGE`), then drop the previous value.
- **Server-side sessions** (`sessions.install(app)`) share state through the
  `sessions` table; expired rows are swept on install and via
  `SessionStore.cleanup_expired()`.
- **Per-app databases:** each `App` owns a `Database` (`app.database`, also
  at `request.state["database"]`) plus its own session store, so two apps in
  one process with different `DATABASE_PATH`s stay isolated. The legacy
  module-level `database.*` helpers are deprecated since 0.6.0a1 (removal
  planned for 0.6.0b1) and are no longer repointed by `make_app()`; use an
  explicit `Database(settings)` instance or `request.state["database"]`.
- **Response caches are per-app:** each `App` owns a `ResponseCache`
  (`app.response_cache`, also at `request.state["response_cache"]`), and
  `@cached` prefers it. The module-level `cache.default_cache` is a
  deprecated fallback for handlers called outside an app request.
- **Static and response caches** are per-process optimisations only; they
  duplicate across workers but never affect correctness. Static serving
  always validates `mtime`/`size` and sends ETags.

SQLite uses WAL mode with a busy timeout, but it has a single writer: keep
write-heavy/multi-host scaling out of scope for this framework tier.
Database creation/migrations run at ASGI lifespan startup (or on first
request if no lifespan is sent), not at import/construction time; call
`app.ensure_initialized()` explicitly when using `app.database` outside a
request lifecycle. The SQLite rate limiter periodically sweeps expired rows
for all keys. WebSocket handshakes are origin-checked the same way as HTTP
CSRF origin checks.

### Testing your app

`kind_knight_framework.testing.TestClient` drives any ASGI app in-process —
no extra dependencies, cookie persistence included, lifespan handled:

```python
from kind_knight_framework.testing import TestClient

async with TestClient(app) as client:
    res = await client.get("/health")
    assert res.status == 200
    res = await client.post("/notes", data={"title": "hi", "csrf": token})
    assert res.status == 303
```

### Example app and deployment

- `examples/mini_app/` — a complete runnable app (sessions, CSRF forms,
  multipart upload, static files, health) with run instructions.
- `examples/deployment/` — Dockerfile, Compose + Cloudflare Tunnel setup,
  systemd unit, and tunnel config snippets to adapt.

## Versioning

Versions follow SemVer-shaped numbers with PEP 440 pre-release suffixes:

- `0.3.0a1` — alpha/testing
- `0.3.0b1` — beta
- `0.3.0rc1` — release candidate
- `0.3.0` — stable
- `0.3.1` — patch
- `0.4.0` — next minor feature set

The single source of truth is `kind_knight_framework/_version.py`; `pyproject.toml` reads it dynamically. Current stable:

```bash
pip install kind-knight-framework==0.5.0   # or: pip install -e .  from a clone
# Pre-releases need pip's --pre flag:
pip install --pre kind-knight-framework==0.6.0a1
```

**0.5.0 breaking change:** the legacy global `@route`/`@websocket`/`dispatch` helpers were removed. Migrate by creating a `Router`, registering on it (`@router.route(...)`), and passing it to `make_app(router=router)` (OAuth `install(app)` already binds to `app.router`).

**0.6.0 (in development):** breaking cleanup of the legacy module-level
database helpers and shared singletons — deprecation warnings landed in
`0.6.0a1` (module-level `database.*` helpers, `cache.default_cache`,
`ratelimit.limiter` fallback) with removal by `0.6.0b1`; the
`OAUTH_FACEBOOK_TRUST_EMAIL` alias is already removed, and Python 3.10 is no
longer supported. Still to come: streaming responses, response-cache
invalidation, an optional Redis rate-limiter backend, and OAuth
mock-transport tests. See `checklist.md` §21; migrate single-app database
helper calls to an explicit `Database(settings)` instance,
`app.database`, or `request.state["database"]` ahead of the removal.

## Extending

Add your own modules (database models, business logic, routes) on top of this foundation. The framework stays lightweight so you can also drop in any async framework if you prefer.

## License

MIT – see the LICENSE file in this repository for details.
