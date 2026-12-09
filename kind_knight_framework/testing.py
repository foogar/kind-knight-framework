"""A small ASGI test client for downstream apps (no httpx required)."""

from __future__ import annotations

import asyncio
import json as _json
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit


@dataclass
class TestResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    cookies: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return _json.loads(self.body.decode("utf-8"))


class TestClient:
    """Drive an ASGI app in-process with cookie persistence.

    Usage::

        async with TestClient(app) as client:
            res = await client.get("/health")
            assert res.status == 200
            res = await client.post("/notes", data={"title": "hi"})

    Lifespan startup/shutdown are sent automatically (best-effort: apps
    that ignore lifespan scopes simply time out and proceed).
    """

    __test__ = False  # not a pytest test class despite the name

    def __init__(self, app: Callable, *, base_url: str = "http://testserver"):
        self.app = app
        self.base_url = base_url
        self.cookies: dict[str, str] = {}
        self._lifespan_task: asyncio.Task | None = None
        self._in: asyncio.Queue = asyncio.Queue()
        self._out: asyncio.Queue = asyncio.Queue()

    async def __aenter__(self) -> "TestClient":
        await self._startup()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def _startup(self) -> None:
        if self._lifespan_task is not None:
            return

        async def receive():
            return await self._in.get()

        async def send(message):
            await self._out.put(message)

        scope = {"type": "lifespan", "asgi": {"version": "3.0"}}
        self._lifespan_task = asyncio.create_task(self.app(scope, receive, send))
        await self._in.put({"type": "lifespan.startup"})
        try:
            await asyncio.wait_for(self._out.get(), timeout=2)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass

    async def aclose(self) -> None:
        if self._lifespan_task is None:
            return
        await self._in.put({"type": "lifespan.shutdown"})
        try:
            await asyncio.wait_for(self._out.get(), timeout=2)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass
        self._lifespan_task.cancel()
        try:
            await self._lifespan_task
        except asyncio.CancelledError:
            pass
        self._lifespan_task = None

    def _store_cookies(self, raw_cookies: list[str]) -> None:
        for raw in raw_cookies:
            pair = raw.split(";", 1)[0]
            if "=" not in pair:
                continue
            name, value = pair.split("=", 1)
            name = name.strip()
            if value.strip() == "" or "max-age=0" in raw.lower():
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value.strip()

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json: Any = None,
        data: dict[str, str] | None = None,
        content: bytes | None = None,
        cookies: dict[str, str] | None = None,
    ) -> TestResponse:
        await self._startup()
        parts = urlsplit(path)
        query_items = parse_qsl(parts.query)
        if params:
            query_items.extend(params.items())
        query = urlencode(query_items).encode()

        body = b""
        extra_headers: dict[str, str] = {}
        if json is not None:
            body = _json.dumps(json).encode("utf-8")
            extra_headers["content-type"] = "application/json"
        elif data is not None:
            body = urlencode(data).encode("utf-8")
            extra_headers["content-type"] = "application/x-www-form-urlencoded"
        elif content is not None:
            body = content

        merged_cookies = dict(self.cookies)
        if cookies:
            merged_cookies.update(cookies)

        raw_headers: list[tuple[bytes, bytes]] = [
            (b"host", urlsplit(self.base_url).netloc.encode() or b"testserver"),
            (b"accept", b"*/*"),
        ]
        for key, value in extra_headers.items():
            raw_headers.append((key.encode(), value.encode()))
        for key, value in (headers or {}).items():
            raw_headers.append((key.lower().encode(), value.encode()))
        if merged_cookies:
            raw_headers.append(
                (
                    b"cookie",
                    "; ".join(f"{k}={v}" for k, v in merged_cookies.items()).encode(),
                )
            )

        scope = {
            "type": "http",
            "method": method.upper(),
            "path": parts.path or "/",
            "query_string": query,
            "headers": raw_headers,
            "client": ("testclient", 50000),
            "scheme": urlsplit(self.base_url).scheme or "http",
            "server": ("testserver", 80),
        }
        sent: list[dict] = []
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await self.app(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        response_body = b"".join(
            m.get("body", b"") for m in sent if m["type"] == "http.response.body"
        )
        response_headers: dict[str, str] = {}
        raw_cookies: list[str] = []
        for key, value in start["headers"]:
            name = key.decode("latin-1").lower()
            text = value.decode("latin-1")
            if name == "set-cookie":
                raw_cookies.append(text)
            else:
                response_headers[name] = text
        self._store_cookies(raw_cookies)
        return TestResponse(
            status=start["status"],
            headers=response_headers,
            body=response_body,
            cookies=raw_cookies,
        )

    async def get(self, path: str, **kwargs) -> TestResponse:
        return await self.request("GET", path, **kwargs)

    async def post(self, path: str, **kwargs) -> TestResponse:
        return await self.request("POST", path, **kwargs)

    async def put(self, path: str, **kwargs) -> TestResponse:
        return await self.request("PUT", path, **kwargs)

    async def patch(self, path: str, **kwargs) -> TestResponse:
        return await self.request("PATCH", path, **kwargs)

    async def delete(self, path: str, **kwargs) -> TestResponse:
        return await self.request("DELETE", path, **kwargs)

    async def head(self, path: str, **kwargs) -> TestResponse:
        return await self.request("HEAD", path, **kwargs)
