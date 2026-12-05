"""Minimal HTTP and WebSocket router for ASGI apps."""

from __future__ import annotations

import re
from typing import Any, Awaitable, Callable, List, Tuple
from urllib.parse import parse_qs

from .web import HTTPError, Request, Response, parse_cookie_header

Handler = Callable[[Request], Awaitable[Response]]
WebSocketHandler = Callable[["WebSocket"], Awaitable[None]]

ROUTES: List[Tuple[str, re.Pattern[str], Handler]] = []
WS_ROUTES: List[Tuple[re.Pattern[str], WebSocketHandler]] = []


def route(method: str, pattern: str) -> Callable[[Handler], Handler]:
    compiled = re.compile(pattern)

    def register(handler: Handler) -> Handler:
        ROUTES.append((method.upper(), compiled, handler))
        return handler

    return register


def websocket(pattern: str) -> Callable[[WebSocketHandler], WebSocketHandler]:
    """Register a WebSocket handler for a path pattern."""

    compiled = re.compile(pattern)

    def register(handler: WebSocketHandler) -> WebSocketHandler:
        WS_ROUTES.append((compiled, handler))
        return handler

    return register


def clear_routes() -> None:
    """Reset the global registries (used by tests)."""

    ROUTES.clear()
    WS_ROUTES.clear()


async def dispatch(request: Request) -> Response:
    is_head = request.method == "HEAD"
    allowed: set[str] = set()
    for method, pattern, handler in ROUTES:
        match = pattern.fullmatch(request.path)
        if not match:
            continue
        if method != request.method and not (is_head and method == "GET"):
            allowed.add(method)
            continue
        request.params = match.groupdict()
        response = await handler(request)
        if is_head:
            response.headers.setdefault("Content-Length", str(len(response.body)))
            response.body = b""
        return response
    if allowed:
        allow = ", ".join(sorted(allowed | ({"HEAD"} if "GET" in allowed else set())))
        raise HTTPError(405, "Method not allowed", {"Allow": allow})
    raise HTTPError(404, "Not found")


class WebSocket:
    """Small, ASGI-shaped wrapper handed to WebSocket handlers."""

    def __init__(self, scope: dict, receive: Callable, send: Callable, params: dict[str, str]):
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
        client = scope.get("client")
        self.client_host = client[0] if client else "unknown"
        self.session: dict[str, Any] = {}
        self.state: dict[str, Any] = {}

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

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


async def websocket_dispatch(scope: dict, receive: Callable, send: Callable) -> None:
    path = scope.get("path", "/")
    for pattern, handler in WS_ROUTES:
        match = pattern.fullmatch(path)
        if not match:
            continue
        ws = WebSocket(scope, receive, send, match.groupdict())
        try:
            from .auth import load_session

            load_session(ws)
        except Exception:
            # Session loading is best-effort for WebSockets; handlers can still
            # reject unauthenticated connections themselves.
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
