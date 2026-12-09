"""HTTP and WebSocket routing.

New code should create an explicit :class:`Router` and pass it to
``make_app(router=...)`` so each application owns its routes.  The
module-level helpers below are a backwards-compatible shim over a default
router; they are deprecated in favour of per-app routers.
"""

from __future__ import annotations

import inspect as _inspect
import re
from typing import Any, Awaitable, Callable, List, Optional, Tuple
from urllib.parse import parse_qs

from .web import HTTPError, Request, Response, parse_cookie_header

Handler = Callable[[Request], Awaitable[Response]]
WebSocketHandler = Callable[["WebSocket"], Awaitable[None]]


class Router:
    """An isolated HTTP + WebSocket route registry for one application."""

    def __init__(self) -> None:
        self.routes: List[Tuple[str, re.Pattern[str], Handler]] = []
        self.ws_routes: List[Tuple[re.Pattern[str], WebSocketHandler]] = []

    def route(self, method: str, pattern: str) -> Callable[[Handler], Handler]:
        compiled = re.compile(pattern)
        method = method.upper()

        def register(handler: Handler) -> Handler:
            for existing_method, existing_pattern, _ in self.routes:
                if existing_method == method and existing_pattern.pattern == pattern:
                    raise ValueError(f"Duplicate route: {method} {pattern}")
            self.routes.append((method, compiled, handler))
            return handler

        return register

    def websocket(self, pattern: str) -> Callable[[WebSocketHandler], WebSocketHandler]:
        compiled = re.compile(pattern)

        def register(handler: WebSocketHandler) -> WebSocketHandler:
            for existing_pattern, _ in self.ws_routes:
                if existing_pattern.pattern == pattern:
                    raise ValueError(f"Duplicate WebSocket route: {pattern}")
            self.ws_routes.append((compiled, handler))
            return handler

        return register

    def clear(self) -> None:
        self.routes.clear()
        self.ws_routes.clear()

    async def dispatch(self, request: Request) -> Response:
        is_head = request.method == "HEAD"
        allowed: set[str] = set()
        for method, pattern, handler in self.routes:
            match = pattern.fullmatch(request.path)
            if not match:
                continue
            if method != request.method and not (is_head and method == "GET"):
                allowed.add(method)
                continue
            request.params = match.groupdict()
            result = handler(request)
            if _inspect.isawaitable(result):
                result = await result
            if not isinstance(result, Response):
                raise HTTPError(500, "Internal server error")
            response = result
            if is_head:
                response.set_header_default("Content-Length", str(len(response.body)))
                response.body = b""
            return response
        if allowed:
            allow = ", ".join(sorted(allowed | ({"HEAD"} if "GET" in allowed else set())))
            raise HTTPError(405, "Method not allowed", {"Allow": allow})
        raise HTTPError(404, "Not found")

    async def websocket_dispatch(
        self,
        scope: dict,
        receive: Callable,
        send: Callable,
        *,
        settings: Any = None,
        database: Any = None,
        session_store: Any = None,
    ) -> None:
        path = scope.get("path", "/")
        for pattern, handler in self.ws_routes:
            match = pattern.fullmatch(path)
            if not match:
                continue
            trusted = getattr(settings, "trusted_proxies", ()) if settings is not None else ()
            ws = WebSocket(scope, receive, send, match.groupdict(), trusted_proxies=trusted)
            if settings is not None:
                ws.state["settings"] = settings
            if database is not None:
                ws.state["database"] = database
            ws.state["session_store"] = session_store
            try:
                from .auth import check_origin

                check_origin(ws)  # type: ignore[arg-type]
            except HTTPError as exc:
                await ws.close(1008, exc.detail)
                return
            except Exception:
                pass
            try:
                from .auth import load_session

                load_session(ws)  # type: ignore[arg-type]
            except Exception:
                # Session loading is best-effort for WebSockets; handlers can
                # still reject unauthenticated connections themselves.
                pass
            try:
                await handler(ws)
            except WebSocketDisconnect:
                return
            except HTTPError as exc:
                await ws.close(1008, exc.detail)
            except Exception:
                await ws.close(1011, "Internal server error")
            return
        await send({"type": "websocket.close", "code": 1008})


# --- Backwards-compatible default router (deprecated) -----------------------

default_router = Router()

ROUTES = default_router.routes
WS_ROUTES = default_router.ws_routes


def route(method: str, pattern: str) -> Callable[[Handler], Handler]:
    """Register on the deprecated default router. Prefer ``Router.route``."""

    return default_router.route(method, pattern)


def websocket(pattern: str) -> Callable[[WebSocketHandler], WebSocketHandler]:
    """Register on the deprecated default router. Prefer ``Router.websocket``."""

    return default_router.websocket(pattern)


def clear_routes() -> None:
    """Reset the default router registries (used by legacy tests)."""

    default_router.clear()


async def dispatch(request: Request) -> Response:
    return await default_router.dispatch(request)


async def websocket_dispatch(
    scope: dict,
    receive: Callable,
    send: Callable,
    *,
    settings: Any = None,
    database: Any = None,
    session_store: Any = None,
) -> None:
    await default_router.websocket_dispatch(
        scope, receive, send, settings=settings, database=database, session_store=session_store
    )


class WebSocket:
    """Small, ASGI-shaped wrapper handed to WebSocket handlers."""

    def __init__(
        self,
        scope: dict,
        receive: Callable,
        send: Callable,
        params: dict[str, str],
        trusted_proxies=(),
    ):
        self.scope = scope
        self._receive = receive
        self._send = send
        self.params = params
        self.path = scope.get("path", "/")
        self.query = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        self.headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1")
            if name in self.headers:
                separator = "; " if name == "cookie" else ", "
                self.headers[name] = f"{self.headers[name]}{separator}{value}"
            else:
                self.headers[name] = value
        self.cookies = parse_cookie_header(self.headers.get("cookie", ""))
        from .web import resolve_client_host

        self.client_host, self.trusted_proxy = resolve_client_host(
            scope, self.headers, trusted_proxies
        )
        self.session: dict[str, Any] = {}
        self.state: dict[str, Any] = {}

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def host(self) -> str:
        return self.headers.get("host") or "localhost"

    async def accept(
        self, subprotocol: str | None = None, headers: list[tuple[bytes, bytes]] | None = None
    ) -> None:
        message: dict[str, Any] = {"type": "websocket.accept"}
        if subprotocol:
            message["subprotocol"] = subprotocol
        if headers:
            message["headers"] = headers
        await self._send(message)

    async def receive(self) -> dict[str, Any]:
        return await self._receive()

    async def receive_text(self) -> str:
        event = await self._receive()
        if event.get("type") == "websocket.disconnect":
            raise WebSocketDisconnect(event.get("code", 1000))
        return event.get("text", "")

    async def receive_json(self) -> Any:
        import json

        return json.loads(await self.receive_text())

    async def send_text(self, data: str) -> None:
        await self._send({"type": "websocket.send", "text": data})

    async def send_bytes(self, data: bytes) -> None:
        await self._send({"type": "websocket.send", "bytes": data})

    async def send_json(self, data: Any) -> None:
        import json

        await self.send_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        message: dict[str, Any] = {"type": "websocket.close", "code": code}
        if reason:
            message["reason"] = reason
        await self._send(message)


class WebSocketDisconnect(Exception):
    def __init__(self, code: int = 1000):
        super().__init__(f"WebSocket disconnected ({code})")
        self.code = code
