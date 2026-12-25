# Feature Implementation Checklist

## 0. Prerequisites — done
- [x] Installable `kind_knight_framework/` package layout.
- [x] `[build-system]`, package discovery, extras, and `py.typed`.
- [x] `auth.start_session` expiry fixed (`session_max_age`, optional `ttl`).
- [x] `SESSION_SECRET` validated by `make_app()` (dev escape: `DEV_AUTH_ENABLED=1`).
- [x] App pipeline: body limit, sessions, rate limit, static, health, errors, CORS, logging.
- [x] Existing tests made runnable; `run_test.py` is a working smoke test.

## 1. Optional feature mechanism — done
- [x] Removed the `optional.json` import-time loader.
- [x] Optional modules are lazy (`__getattr__` + `TYPE_CHECKING` hints).
- [x] Features expose explicit `install(app)` / `register_routes()` entrypoints.
- [x] Submodule access works (`kkf.cors`, `kkf.templates`, `kkf.sessions`).

## 2. Dependency management — done
- [x] `oauth = ["httpx"]` (pure Python).
- [x] `oauth-oidc = ["httpx", "pyjwt[crypto]"]` (extra reserved for JWT verification).
- [x] `templating = ["jinja2"]`.
- [x] CORS, logger, health, cache, sessions use only the standard library.
- [x] `websockets` is not a runtime dependency (the ASGI server owns transport).
- [x] README documents installation and usage.

## 3. ASGI dispatch / WebSocket — done
- [x] `dispatch()` remains HTTP-only; the app switches on `scope["type"]`.
- [x] `router.websocket()` + `websocket_dispatch()` with connect/receive/close.
- [x] Path params, headers, cookies, and best-effort session loading at handshake.
- [x] Tests use a direct ASGI harness; HTTP tests still pass.

## 4. Configuration — done
- [x] `Settings` can be passed to `make_app()`; env vars are defaults.
- [x] App-relative `STATIC_DIR` / `TEMPLATES_DIR`.
- [x] `ProviderConfig` per OAuth provider (`OAUTH_<PROVIDER>_*`).
- [x] `CorsConfig.from_env()` and `TemplateEngine(directory, ...)`.
- [x] Provider-specific fields removed from core settings/schema.

## 5. OAuth — done (except optional OIDC)
- [x] `httpx` + PKCE; userinfo-based identity; no default `id_token` parsing.
- [x] Independent random `state` + verifier in short-lived HttpOnly cookies.
- [x] Callback verifies state, exchanges code, resolves user, starts session.
- [x] `users` + `oauth_accounts(provider, subject)`; session stores only `users.id`.
- [x] Resolution order: known identity → explicit link → verified-email auto-link → create.
- [x] Per-provider `trust_email`; Google/Azure on, GitHub/Facebook off by default.
- [x] Explicit link/unlink; unlink refuses the last login method; conflict → 409.
- [x] Migration from `google_sub`; nullable email; lowercase matching.
- [x] Race handling on `(provider, subject)`; `IntegrityError` re-resolution.
- [x] Provider adapters: Google, GitHub, Facebook, Azure.
- [x] Invite matching helper uses all verified emails (`pending_invites`).
- [x] Epoch-based revocation (`session_epoch`) by default.
- [x] Opt-in server-side session table (`sessions.install(app)`).
- [x] `/auth/<provider>/login|callback`, `/auth/logout`, `/auth/logout-all`,
      `/auth/unlink/<provider>`, `/auth/me`, `/auth/providers`.
- [x] Optional `oauth-oidc` helper (`provider.verify_id_token(token, nonce=...)`);
      the default callback still uses userinfo.
- [ ] Optional provider token revocation hook (only if refresh tokens are stored).

## 5a. Mobile / PWA — done (app-side items noted)
- [x] Top-level redirect flow; no popups/WebViews in the framework.
- [x] Absolute HTTPS redirect URI from `PUBLIC_BASE_URL`; exact-match helper.
- [x] Short-lived (10 min) `state` cookie with error responses.
- [x] `Secure` + `__Host-` prefix when secure; `SameSite=Lax` default.
- [ ] Service-worker cache exclusions (`/auth/*`) are the app's responsibility.
- [x] Credentialed cross-site cookies configurable via `SESSION_COOKIE_SAMESITE`;
      CORS still requires an explicit origin (documented).

## 6. Templating + CSRF — done
- [x] `Request.form()` parses `application/x-www-form-urlencoded`.
- [x] `require_csrf` accepts header, form field, or JSON field.
- [x] `TemplateEngine.render()` returns a `Response`; autoescape on.
- [x] `csrf_field()` template global and `csrf_token` context value.

## 7. CORS — done
- [x] Preflight handling and actual-response headers.
- [x] Explicit-origin echo with credentials; `Vary: Origin`.
- [x] `X-CSRF-Token` allowed by default.
- [x] Config via `CorsConfig` / `CorsConfig.from_env()`.

## 8. Response caching — done
- [x] Opt-in `@cached` decorator, stdlib TTL cache.
- [x] Clones responses (HEAD/body mutations do not leak).
- [x] Key includes method, path, query, identity, and `Accept`.
- [x] Skips `Set-Cookie` and `Cache-Control: no-store` responses.
- [ ] Invalidation API beyond `clear()` (per-key/pattern) if needed later.

## 9. Logging — done
- [x] Pipeline request logging (request id, method, path, status, duration).
- [x] Plain and JSON formatters; no cookies/tokens logged.

## 10. Health — done
- [x] Explicit `Health` install through `make_app(health=...)`.
- [x] Optional database connectivity check; 503 when degraded.

## 10a. Security headers / CSP — done
- [x] Baseline headers applied to every response (including errors/static/health).
- [x] HSTS only over HTTPS / `X-Forwarded-Proto: https`.
- [x] Configurable `X-Frame-Options`, referrer, permissions, COOP/CORP.
- [x] Opt-in structured CSP (`CspConfig`) and raw policy (`CSP_POLICY`).
- [x] Report-only mode and per-request nonce for templates.
- [x] `make_app(security=False)` opt-out; tests for headers, HSTS, CSP, nonce.

## 10b. Application extension points — done
- [x] `make_app(error_handler=...)` for HTML/API error rendering, including 500s.
- [x] Numbered `migrations` above `SCHEMA_VERSION`, run once in transactions.
- [x] OAuth `next` return-to, signed cookie, local-path validation.
- [x] Configurable `SESSION_COOKIE_NAME` with `__Host-`/secure validation.
- [x] `Origin` / `Sec-Fetch-Site` checks in `require_csrf`.
- [x] Production `SESSION_SECRET` minimum length and placeholder rejection.

## 11. Testing & deployment — done
- [x] Isolated tests for router, app pipeline, auth, OAuth, CORS, cache,
      templates, health, logging, sessions, and migration.
- [x] Tests pass without optional deps (templating skips if Jinja2 is absent).
- [x] CI matrix installs core plus each extra.
- [ ] Add a test for real provider HTTP calls (mock transport) if desired.

## 11a. Versioning — done
- [x] SemVer + PEP 440 pre-release scheme (`0.3.0a1`, `0.3.0b1`, `0.3.0rc1`, `0.3.0`).
- [x] Single source of truth in `kind_knight_framework/_version.py`.
- [x] `pyproject.toml` reads the version dynamically.
- [x] README documents pre-release installation.

## 12. Documentation & license — done
- [x] README covers configuration, optional features, OAuth linking, templates,
      CORS, WebSockets, sessions, and caching.
- [x] LICENSE copyright holder confirmed: Foogar.

## 13. Remediation plan — decisions adopted (1B, 2B, 3B)
- [x] **1B PWA boundary:** docs + copyable example assets only (`examples/pwa/`);
      no framework-generated service worker/manifest, no packaged frontend.
- [x] **2B Shared state:** pluggable rate-limiter backend protocol; in-memory default
      for single-worker deployments; opt-in SQLite-backed limiter for multi-worker
      on one host. Static/response caches stay per-process (bounded, documented).
      Signed-cookie sessions remain the multi-worker-safe default.
- [x] **3B Router:** explicit per-app `Router` bound via `make_app(router=...)`;
      module-level `@route`/`@websocket` retained as a deprecated shim over a
      default router for one pre-release cycle. OAuth registers on `app.router`.

## 14. Remediation implementation
### 14a. PWA pairing (1B)
- [x] README: backend-vs-PWA split, manifest/SW/client-storage responsibilities.
- [x] `examples/pwa/`: `manifest.webmanifest`, `sw.js` (root-scope note, excludes
      `/auth/*` and API/authenticated responses), registration + offline-outbox notes.
- [x] README: deployment topology (one worker + SQLite default; effect of `--workers N`).

### 14b. Per-app router (3B)
- [x] `Router` class with own HTTP/WebSocket registries and dispatch methods.
- [x] `make_app(router=...)`; `App` dispatches via `self.router` only.
- [x] Global decorators/dispatch retained as deprecated default-router shim.
- [x] OAuth `install(app)` registers on `app.router`; no global `_prefix` reliance.
- [x] Tests: two apps in one process serve disjoint HTTP/WebSocket/OAuth routes.

### 14c. State backends (2B)
- [x] Rate-limiter backend protocol; per-app limiter instance (no module singleton use by `App`).
- [x] Opt-in SQLite-backed rate limiter (`RATE_LIMIT_BACKEND=sqlite` / explicit object).
- [x] Bounded static cache; per-app response-cache attribute.
- [x] Server-side session expiry cleanup (`cleanup_expired`).

### 14d. Error-handler fallback hardening
- [x] Broken handler fallback returns JSON **with** baseline security headers.
- [x] Unhandled errors never leak exception text/tracebacks in the body.
- [x] Security headers applied even if request construction failed.
- [x] Handler contract validated (sync/async `Response` only; otherwise fallback).

### 14e. Facebook email-trust de-conflation
- [x] `email_verified` means provider-asserted only (Facebook: always `False`).
- [x] Separate explicit `allow_unverified_email_linking` policy for auto-linking.
- [x] `OAUTH_FACEBOOK_TRUST_EMAIL` kept as deprecated alias + startup warning.
- [x] No synthesized `email_verified=1` persisted for Facebook identities.

### 14f. Release
- [x] Version bump to `0.4.0a1`; README pre-release/install docs updated.
- [x] Full test suite passes; commit and tag.

## 15. Per-app database/session isolation (approach A) — done
- [x] `Database` class bound per-`App` (`app.database`, `request.state["database"]`);
      module-level `database.*` helpers retained as legacy default binding.
- [x] Auth epoch checks, OAuth resolution, health DB check, SQLite rate limiter,
      and server-side sessions all resolve the request's own database/store.
- [x] `sessions.install(app)` binds the store to `app.database` (global kept only
      as legacy fallback for code calling session helpers outside a request).
- [x] Regression tests: two apps with different database files stay isolated;
      a session store installed on one app is not honoured by the other.
- [x] Version bump to `0.4.0a2`.

## 16. Post-audit batch (trusted proxy / cache / auth prefix / headers) — done
- [x] `TRUSTED_PROXIES` setting: client IP from `X-Forwarded-For` only when the
      direct peer is a trusted proxy (exact IP or CIDR); forwarded proto/host
      honoured only then (security HSTS, OAuth base URL, CSRF origin host).
- [x] `@cached` bypasses `Authorization` and `no-cache`/`no-store` requests;
      never stores `private`/`no-store` responses (`X-Cache: BYPASS`).
- [x] Auth rate-limit tier follows the configured OAuth mount prefix
      (`make_app(auth_prefix=…)`, set automatically by OAuth `install()`).
- [x] Case-insensitive header writes (`Response.set_header[_default]`) in
      security, CORS, logger, router, and app sending — no duplicate
      case-variant headers.
- [x] Version bump to `0.4.0a3`.

## 17. Cloudflare client IP — done
- [x] `CF-Connecting-IP` preferred over `X-Forwarded-For` for trusted peers
      only (untrusted peers cannot spoof either header).
- [x] README Cloudflare Tunnel recipe: loopback bind, `TRUSTED_PROXIES=127.0.0.1,::1`,
      `SESSION_COOKIE_SECURE=1`, explicit `PUBLIC_BASE_URL`.
- [x] Version bump to `0.4.0a4`.

## 18. Post-audit sweep + backlog batch — done
- [x] SQLite rate limiter: periodic global sweep of expired events (all keys).
- [x] WebSocket handshake reuses `check_origin` (cross-site upgrades rejected).
- [x] Route handler contract: sync/async `Response` only; otherwise generic 500.
- [x] `.env` precedence: app `.env` overrides package `.env`, never real env vars.
- [x] Session-epoch cache (default 5s, `SESSION_EPOCH_CACHE_SECONDS=0` disables;
      `bump_session_epoch` invalidates in-process immediately).
- [x] OIDC JWKS clients cached per endpoint.
- [x] Static single-range responses (`206`/`416`, `Accept-Ranges`); true
      streaming remains deferred (`Response` bodies are in-memory).
- [x] DB init deferred to lifespan startup / first request (`ensure_initialized()`).
- [x] OAuth home configurable (`oauth_home` / `install(..., home=...)`).
- [x] CI matrix covers Python 3.10–3.13.
- [x] Version bump to `0.4.0a5`.

## 19. Completeness bundle (example app, test client, uploads, deployment) — done
- [x] `kind_knight_framework.testing.TestClient` (cookies, lifespan, no extra deps).
- [x] Multipart form parsing (`Request.multipart()`, `UploadedFile`; `form()` covers both).
- [x] Runnable `examples/mini_app/` (sessions, CSRF, upload, static, health) +
      end-to-end test through `TestClient`.
- [x] Deployment snippets in `examples/deployment/` (Dockerfile, Compose+tunnel,
      systemd unit, cloudflared config) with README guidance.
- [x] README: testing section, multipart notes, example/deployment pointers.
- [x] Version bump to `0.4.0b1` (beta for downstream soak before stable `0.4.0`;
      shim removal stays scheduled for `0.5.0`).
- [x] Soak complete: `0.4.0b1` ran in production (Checklist) without issues;
      promoted to stable `0.4.0`.

## 20. 0.5.0 features — done (alpha)
- [x] **Breaking:** removed legacy global router shim (`route`/`websocket`/
      `dispatch`/`clear_routes`); apps use explicit per-app `Router`.
- [x] Lifespan hooks: `on_startup`/`on_shutdown` (sync/async, shutdown reversed;
      startup failure sends `lifespan.startup.failed`).
- [x] gzip compression (`make_app(gzip=True)` / `GZIP_ENABLED`, min-size threshold,
      honours `Accept-Encoding` q=0, skips HEAD/range/private-transform cases).
- [x] Session-secret rotation grace (`SESSION_SECRET_PREVIOUS` verify-only;
      new cookies always sign with the current secret).
- [x] Version bump to `0.5.0`.

## 21. 0.6.0 — kitchen-sink bundle (breaking changes allowed)
Scope decided 2026-12-25: all remaining deferred items in one release.
Alpha pattern mirrors 0.4/0.5: deprecate in a1, remove in b1, soak, then stable.
Explicitly out of scope: settings-singleton removal, framework-generated
service workers (decision 1B stands), request-body streaming, WebSocket changes.

### 21a. Breaking cleanup (`0.6.0a1`, removal by `0.6.0b1`) — done
- [x] Deprecate (warnings in a1, remove in b1): legacy module-level database
      layer (`database.default_database()`, `database.configure()`, module
      helpers `connect`/`connection`/`init_db`/`get_user`/`user_by_email`/…).
      Top-level exports stay until b1 but warn on call. Migration path:
      explicit `Database(settings)`, `app.database`, `request.state["database"]`.
      (`make_app()` no longer calls `database.configure()`.)
- [x] Switch internal `default_database()` fallbacks (`health`, `sessions`,
      `auth`, `auth.oauth`, `ratelimit`) to the per-app database; request-less
      paths bind a `Database` to the request's settings. Health with
      `check_db` and no bound database now reports degraded (503) instead of
      checking a global database. (Also fixed `Database.pending_invites`
      calling the module-level `verified_emails` instead of `self`.)
- [x] Remove deprecated `OAUTH_FACEBOOK_TRUST_EMAIL` alias (use
      `OAUTH_FACEBOOK_ALLOW_UNVERIFIED_EMAIL_LINKING`).
- [x] De-singleton shared state: per-app `ResponseCache` by default
      (`request.state["response_cache"]`, `@cached` prefers it,
      `cache.install()` makes a fresh cache); `cache.default_cache` is now a
      deprecated fallback. `ratelimit.check()` without
      `request.state["rate_limiter"]` warns and uses the deprecated
      module-level `ratelimit.limiter` (removal in b1).
- [x] Drop Python 3.10 (EOL Oct 2026): `requires-python >=3.11`, CI matrix
      3.11–3.14, README/CI docs updated.
- [x] Version bump to `0.6.0a1`; README documents the breaking changes.
      Test suite migrated off the legacy helpers (97 tests pass).

### 21b. Streaming responses + cache invalidation (`0.6.0a2`)
- [ ] `StreamingResponse`: sync/async iterable of `bytes` chunks; generators
      and files closed on completion and on client disconnect.
- [ ] `App._send` emits multiple `http.response.body` messages (`more_body`),
      correct HEAD handling, no `Content-Length` for streams.
- [ ] File-response helper with single-range support on streamed slices;
      static serving streams large files instead of `read_bytes()` (stat-based
      ETags for streamed files, SHA ETags for the cached small-file path).
- [ ] Interactions: `@cached` and gzip bypass streaming responses; logger and
      `TestClient` handle multi-chunk bodies (chunk-boundary test).
- [ ] Request bodies stay buffered under `max_body_bytes` (streaming requests
      out of scope, documented).
- [ ] `ResponseCache` invalidation API: `delete(key)`, prefix invalidation,
      and tag-based invalidation via `@cached(tags=[...])` (closes §8 item).

### 21c. Scaling backends + OAuth hardening (`0.6.0a3`)
- [ ] Optional `redis` extra; `RedisRateLimiter` implementing the sync
      `RateLimitBackend` protocol (sorted-set sliding window),
      `RATE_LIMIT_BACKEND=redis` / `REDIS_URL`, lazy import, fake-client
      injection so tests need no server. Redis session store only if it falls
      out naturally, otherwise deferred.
- [ ] OAuth provider HTTP tests via `httpx.MockTransport`: audit providers for
      a transport/client injection point (default behaviour unchanged), then
      cover login/callback/userinfo flows (closes §11 item).
- [ ] Token-revocation hook — decision gate: framework stores no provider
      refresh tokens today, so either document as a non-goal or add a provider
      `revoke_token` hook invoked on unlink/logout only if tokens get stored.
      No dead code without a consumer.

### 21d. Release
- [ ] Remove everything deprecated in a1; version bump to `0.6.0b1` (beta soak
      in Checklist production, as with 0.4.0/0.5.0).
- [ ] README: final 0.6.0 breaking-change/migration notes, stable install command.
- [ ] Full test suite + CI matrix green; commit, tag `v0.6.0`, push.
