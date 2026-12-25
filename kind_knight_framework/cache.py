"""Opt-in, in-memory response caching."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from functools import wraps
from typing import Any, Awaitable, Callable

from .web import Request, Response

Handler = Callable[[Request], Awaitable[Response]]


@dataclass
class _Entry:
    expires_at: float
    response: Response


class ResponseCache:
    def __init__(self, max_entries: int = 256) -> None:
        self.max_entries = max_entries
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Response | None:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if entry.expires_at <= now:
                del self._entries[key]
                return None
            return entry.response.clone()

    def set(self, key: str, response: Response, ttl: float) -> None:
        with self._lock:
            if len(self._entries) >= self.max_entries:
                self._prune_locked()
            self._entries[key] = _Entry(
                expires_at=time.monotonic() + max(0.0, ttl),
                response=response.clone(),
            )

    def _prune_locked(self) -> None:
        now = time.monotonic()
        expired = [key for key, entry in self._entries.items() if entry.expires_at <= now]
        for key in expired:
            del self._entries[key]
        if len(self._entries) >= self.max_entries:
            # Drop the oldest entries; dict insertion order is close enough for
            # a small in-process cache.
            for key in list(self._entries)[: max(1, self.max_entries // 4)]:
                del self._entries[key]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


# Deprecated process-wide fallback (since 0.6.0a1): ``App`` instances now own
# a per-app ``ResponseCache`` and ``@cached`` prefers
# ``request.state["response_cache"]``.  Kept for code calling decorated
# handlers outside an app request; removal planned for 0.6.0b1.
default_cache = ResponseCache()


def cache_key(request: Request) -> str:
    uid = request.session.get("uid")
    identity = f"user:{uid}" if isinstance(uid, int) else "anon"
    query = "&".join(
        f"{key}={value}"
        for key in sorted(request.query)
        for value in request.query[key]
    )
    return (
        f"{request.method}:{request.path}?{query}:"
        f"{identity}:{request.header('accept')}"
    )


def cached(
    ttl: float = 60.0,
    *,
    cache: ResponseCache | None = None,
    key_func: Callable[[Request], str] | None = None,
) -> Callable[[Handler], Handler]:
    def decorator(handler: Handler) -> Handler:
        @wraps(handler)
        async def wrapper(request: Request) -> Response:
            # Per-app cache wins (set by App); the explicit ``cache=`` argument
            # overrides it, and the deprecated module-level ``default_cache``
            # is only a fallback for handlers called outside an app request.
            store = (
                cache
                or request.state.get("response_cache")
                or default_cache
            )
            if request.method not in {"GET", "HEAD"}:
                return await handler(request)
            # Never serve/store shared cache entries for credentialed or
            # explicitly uncacheable requests.  The default key varies only
            # by cookie-session uid, so Authorization-authenticated traffic
            # would otherwise share the anonymous bucket.
            request_cc = request.header("cache-control").lower()
            bypass = (
                bool(request.header("authorization"))
                or "no-cache" in request_cc
                or "no-store" in request_cc
            )
            if bypass:
                response = await handler(request)
                response.set_header("X-Cache", "BYPASS")
                return response
            key = (key_func or cache_key)(request)
            hit = store.get(key)
            if hit is not None:
                hit.set_header("X-Cache", "HIT")
                return hit
            response = await handler(request)
            response_cc = response.header("cache-control").lower()
            cacheable = (
                response.status == 200
                and not response.cookies
                and "no-store" not in response_cc
                and "private" not in response_cc
            )
            if cacheable:
                store.set(key, response, ttl)
            response.set_header("X-Cache", "MISS")
            return response

        return wrapper

    return decorator


def install(app: Any, ttl: float = 60.0) -> ResponseCache:
    """Give ``app`` its own response cache (never a shared singleton)."""
    store = ResponseCache()
    app.response_cache = store
    app.response_cache_ttl = ttl
    return store
