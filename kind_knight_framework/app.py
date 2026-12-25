"""ASGI application pipeline: sessions, rate limiting, routing, errors."""

from __future__ import annotations

import gzip
import inspect
import logging
import threading
import time
import uuid
from typing import Any, Awaitable, Callable, Mapping, Sequence, Union

from . import auth, database, ratelimit
from .cache import ResponseCache
from .config import Settings, settings as default_settings
from .cors import Cors, CorsConfig
from .health import Health
from .logger import RequestLogger
from .router import Router
from .security import Security, SecurityConfig
from .static import serve_static
from .web import HTTPError, Request, Response, json_response

LOGGER = logging.getLogger("kind_knight_framework.app")
MAX_BODY_BYTES = 1024 * 1024

ErrorHandler = Callable[[Request, HTTPError], Union[Response, Awaitable[Response]]]
Migration = Callable[[Any], None]
LifecycleHook = Callable[["App"], Union[None, Awaitable[None]]]

_COMPRESSIBLE_PREFIXES = (
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "image/svg+xml",
    "text/",
)


def _accepts_gzip(request: Request) -> bool:
    for part in request.header("accept-encoding").split(","):
        bits = [piece.strip() for piece in part.split(";")]
        if bits and bits[0].lower() == "gzip":
            params = {piece.split("=", 1)[0].strip().lower(): piece.split("=", 1)[-1].strip() for piece in bits[1:] if "=" in piece}
            return params.get("q", "1") not in {"0", "0.0", "0.00", "0.000"}
    return False


async def _read_body(
    receive: Callable[[], Awaitable[dict]], limit: int = MAX_BODY_BYTES
) -> bytes:
    body = bytearray()
    while True:
        event = await receive()
        if event.get("type") == "http.disconnect":
            raise HTTPError(499, "Client disconnected")
        chunk = event.get("body", b"")
        body.extend(chunk)
        if len(body) > limit:
            raise HTTPError(413, "Request body too large")
        if not event.get("more_body"):
            return bytes(body)


def error_response(exc: HTTPError) -> Response:
    return json_response({"detail": exc.detail}, status=exc.status, headers=exc.headers)


class App:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        cors: Cors | CorsConfig | None = None,
        health: Health | bool | None = True,
        request_logger: RequestLogger | None = None,
        security: Security | SecurityConfig | bool | None = None,
        error_handler: ErrorHandler | None = None,
        migrations: Mapping[int, Migration] | None = None,
        router: Router | None = None,
        rate_limiter: Any = None,
        response_cache: Any = None,
        auth_prefix: str = "/auth/",
        oauth_home: str = "/",
        on_startup: Sequence[LifecycleHook] = (),
        on_shutdown: Sequence[LifecycleHook] = (),
        gzip: bool | None = None,
        gzip_min_bytes: int | None = None,
        static_dir: Any = None,
        static_prefix: str = "/static",
        initialize_db: bool = True,
        validate_sessions: bool = True,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        self.settings = settings or default_settings
        self.settings.validate()
        # Per-app database handle: framework internals always use this
        # instance (via request.state), so apps never share a database by
        # accident.  The legacy module-level database helpers are deprecated
        # since 0.6.0a1 and no longer repointed here.
        self.database = database.Database(self.settings)
        self.static_dir = static_dir or self.settings.static_dir
        self.static_prefix = static_prefix.rstrip("/")
        self.max_body_bytes = max_body_bytes
        self.validate_sessions = validate_sessions

        if isinstance(cors, CorsConfig):
            cors = Cors(cors)
        self.cors: Cors | None = cors
        if health is True:
            health = Health()
        self.health: Health | None = health if health is not False else None
        if security is False:
            self.security: Security | None = None
        elif isinstance(security, SecurityConfig):
            self.security = Security(security)
        elif isinstance(security, Security):
            self.security = security
        else:
            self.security = Security(
                SecurityConfig.from_env(self.settings.csp_enabled)
            )
        self.request_logger = request_logger
        self.error_handler = error_handler
        self.migrations = migrations
        self.router = router or Router()
        self.rate_limiter = rate_limiter or ratelimit.make_limiter(
            getattr(self.settings, "rate_limit_backend", "memory"),
            database=self.database,
        )
        self.response_cache = response_cache or ResponseCache()
        self.auth_prefix = auth_prefix if auth_prefix.endswith("/") else auth_prefix + "/"
        self.oauth_home = oauth_home or "/"
        self.on_startup = tuple(on_startup or ())
        self.on_shutdown = tuple(on_shutdown or ())
        self.gzip_enabled = (
            getattr(self.settings, "gzip_enabled", False) if gzip is None else bool(gzip)
        )
        self.gzip_min_bytes = (
            int(getattr(self.settings, "gzip_min_bytes", 1024))
            if gzip_min_bytes is None
            else int(gzip_min_bytes)
        )
        self.session_store = None
        # Database initialisation is deferred to lifespan startup (or the
        # first request) instead of happening at import/construction time.
        self._initialize_db = initialize_db
        self._db_initialized = False
        self._init_lock = threading.Lock()

    def ensure_initialized(self) -> None:
        if not self._initialize_db:
            return
        with self._init_lock:
            if not self._db_initialized:
                self.database.init_db(extra_migrations=self.migrations)
                self._db_initialized = True

    async def _run_hooks(self, hooks: Sequence[LifecycleHook]) -> None:
        for hook in hooks:
            result = hook(self)
            if inspect.isawaitable(result):
                await result

    async def _lifespan(self, receive: Callable, send: Callable) -> None:
        while True:
            event = await receive()
            if event.get("type") == "lifespan.startup":
                try:
                    self.ensure_initialized()
                    await self._run_hooks(self.on_startup)
                except Exception as exc:
                    LOGGER.exception("Startup failed")
                    await send(
                        {
                            "type": "lifespan.startup.failed",
                            "message": f"{type(exc).__name__}: {exc}",
                        }
                    )
                    return
                await send({"type": "lifespan.startup.complete"})
            elif event.get("type") == "lifespan.shutdown":
                for hook in reversed(self.on_shutdown):
                    try:
                        result = hook(self)
                        if inspect.isawaitable(result):
                            await result
                    except Exception:
                        LOGGER.exception("Shutdown hook failed")
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope.get("type") == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope.get("type") == "websocket":
            self.ensure_initialized()
            await self.router.websocket_dispatch(
                scope,
                receive,
                send,
                settings=self.settings,
                database=self.database,
                session_store=self.session_store,
            )
            return
        if scope.get("type") != "http":
            return

        started = time.perf_counter()
        request: Request | None = None
        try:
            self.ensure_initialized()
            # Build the request before reading the body so error responses
            # (413 body-too-large, 499 disconnect) still receive security and
            # CORS headers.
            request = Request.from_scope(
                scope, b"", trusted_proxies=getattr(self.settings, "trusted_proxies", ())
            )
            request.state["request_id"] = (
                request.header("x-request-id") or uuid.uuid4().hex
            )
            request.state["settings"] = self.settings
            request.state["database"] = self.database
            request.state["session_store"] = self.session_store
            request.state["rate_limiter"] = self.rate_limiter
            request.state["response_cache"] = self.response_cache
            request.state["auth_prefix"] = self.auth_prefix
            request.state["oauth_home"] = self.oauth_home
            if self.security is not None:
                self.security.prepare(request)
            body = await _read_body(receive, self.max_body_bytes)
            request.body = body
            auth.load_session(request, validate_epoch=self.validate_sessions)

            preflight = self.cors.preflight(request) if self.cors else None
            if preflight is not None:
                response = preflight
            elif self.health is not None and request.path == self.health.path:
                response = self.health.response(request)
            else:
                limited = ratelimit.check(request)
                if limited is not None:
                    response = limited
                elif (
                    self.static_prefix
                    and request.path.startswith(self.static_prefix + "/")
                ):
                    relative = request.path[len(self.static_prefix) + 1 :]
                    response = serve_static(request, relative, base_dir=self.static_dir)
                else:
                    response = await self.router.dispatch(request)
        except HTTPError as exc:
            response = await self._error_response(request, exc)
        except Exception:
            LOGGER.exception("Unhandled error while processing %s", scope.get("path"))
            response = await self._error_response(
                request, HTTPError(500, "Internal server error")
            )

        if self.security is not None:
            # Applied even when the request could not be built, so early
            # failures still carry the baseline headers.
            self.security.apply(request, response)
        if request is not None:
            if self.cors is not None:
                self.cors.apply(request, response)
            self._maybe_compress(request, response)
            if self.request_logger is not None:
                self.request_logger.log(
                    request, response, (time.perf_counter() - started) * 1000
                )

        await self._send(send, response, request)

    async def _error_response(
        self, request: Request | None, exc: HTTPError
    ) -> Response:
        if self.error_handler is not None and request is not None:
            try:
                result = self.error_handler(request, exc)
                if inspect.isawaitable(result):
                    result = await result
                if not isinstance(result, Response):
                    raise TypeError("error_handler must return a Response")
                return result
            except Exception:
                # Never leak the handler's failure (or the original error's
                # internals) to the client; the traceback stays in the log.
                LOGGER.exception("Error handler failed for %s", request.path)
        return error_response(exc)

    def _maybe_compress(self, request: Request, response: Response) -> None:
        if not self.gzip_enabled or request.method == "HEAD":
            return
        if response.status != 200 or len(response.body) < self.gzip_min_bytes:
            return
        if response.header("Content-Encoding") or response.header("Content-Range"):
            return
        if "no-transform" in response.header("Cache-Control").lower():
            return
        content_type = response.header("Content-Type").split(";", 1)[0].strip().lower()
        if content_type and not content_type.startswith(_COMPRESSIBLE_PREFIXES):
            return
        if not _accepts_gzip(request):
            return
        response.body = gzip.compress(response.body)
        response.set_header("Content-Encoding", "gzip")
        vary = response.header("Vary")
        parts = [p.strip() for p in vary.split(",") if p.strip()] if vary else []
        if "accept-encoding" not in {p.lower() for p in parts}:
            parts.append("Accept-Encoding")
        response.set_header("Vary", ", ".join(parts))
        for key in [k for k in response.headers if k.lower() == "content-length"]:
            del response.headers[key]

    async def _send(
        self, send: Callable, response: Response, request: Request | None
    ) -> None:
        headers: list[tuple[bytes, bytes]] = []
        body = response.body
        if request is not None and request.method == "HEAD":
            response.set_header_default("Content-Length", str(len(body)))
            body = b""
        elif body and response.header("Content-Length") == "":
            response.set_header("Content-Length", str(len(body)))

        for key, value in response.headers.items():
            headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))
        for cookie in response.cookies:
            headers.append((b"set-cookie", cookie.encode("latin-1")))

        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body})


def make_app(
    settings: Settings | None = None,
    *,
    cors: Cors | CorsConfig | None = None,
    health: Health | bool | None = True,
    request_logger: RequestLogger | None = None,
    security: Security | SecurityConfig | bool | None = None,
    error_handler: ErrorHandler | None = None,
    migrations: Mapping[int, Migration] | None = None,
    router: Router | None = None,
    rate_limiter: Any = None,
    response_cache: Any = None,
    auth_prefix: str = "/auth/",
    oauth_home: str = "/",
    on_startup: Sequence[LifecycleHook] = (),
    on_shutdown: Sequence[LifecycleHook] = (),
    gzip: bool | None = None,
    gzip_min_bytes: int | None = None,
    static_dir: Any = None,
    static_prefix: str = "/static",
    initialize_db: bool = True,
    validate_sessions: bool = True,
    **kwargs: Any,
) -> App:
    return App(
        settings,
        cors=cors,
        health=health,
        request_logger=request_logger,
        security=security,
        error_handler=error_handler,
        migrations=migrations,
        router=router,
        rate_limiter=rate_limiter,
        response_cache=response_cache,
        auth_prefix=auth_prefix,
        oauth_home=oauth_home,
        on_startup=on_startup,
        on_shutdown=on_shutdown,
        gzip=gzip,
        gzip_min_bytes=gzip_min_bytes,
        static_dir=static_dir,
        static_prefix=static_prefix,
        initialize_db=initialize_db,
        validate_sessions=validate_sessions,
        **kwargs,
    )
