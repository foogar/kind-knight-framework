"""Per-identity sliding-window rate limiter with pluggable backends.

The default in-memory backend is per-process: under ``uvicorn --workers N``
each worker enforces the limit independently, so the *effective* limit is
``configured * N`` and windows reset on restart.  For multi-worker
deployments on one host use :class:`SQLiteRateLimiter`
(``RATE_LIMIT_BACKEND=sqlite``), which shares counters through the app
database.  Neither backend shares state across hosts.
"""

from __future__ import annotations

import threading
import time
import warnings
from collections import deque
from typing import Optional, Protocol, Tuple

from .config import settings
from .web import Request, Response, json_response

AUTH_PREFIX = "/auth/"
SWEEP_INTERVAL_SECONDS = 300


class RateLimitBackend(Protocol):
    def check(self, tier: str, key: str, limit: int, window: int) -> Tuple[bool, int]: ...

    def reset(self) -> None: ...


class SlidingWindowLimiter:
    """In-memory sliding-window limiter (single process only)."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def check(self, tier: str, key: str, limit: int, window: int) -> Tuple[bool, int]:
        now = time.monotonic()
        bucket_key = f"{tier}:{key}"
        with self._lock:
            if now - self._last_sweep > SWEEP_INTERVAL_SECONDS:
                self._sweep(now)
                self._last_sweep = now
            bucket = self._buckets.get(bucket_key)
            if bucket is None:
                bucket = deque()
                self._buckets[bucket_key] = bucket
            while bucket and now - bucket[0] > window:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(window - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def _sweep(self, now: float) -> None:
        stale = [
            k
            for k, b in self._buckets.items()
            if not b or now - b[-1] > SWEEP_INTERVAL_SECONDS * 4
        ]
        for k in stale:
            del self._buckets[k]

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._last_sweep = time.monotonic()


class SQLiteRateLimiter:
    """Rate limiter sharing counters via the app's SQLite database.

    Suitable for multiple workers on one host sharing one database file.
    Every check is a write transaction, so very high request rates will
    contend on SQLite's single writer — prefer Redis (future extra) for
    high-traffic multi-host deployments.
    """

    def __init__(self, database=None) -> None:
        self._database = database
        self._ensured = False
        self._last_sweep = time.monotonic()
        self._max_window = 0

    def _db(self):
        if self._database is not None:
            return self._database
        from .database import Database

        return Database(settings)

    def _ensure(self, conn) -> None:
        if not self._ensured:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    tier TEXT NOT NULL,
                    bucket_key TEXT NOT NULL,
                    ts REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_limit_events "
                "ON rate_limit_events(tier, bucket_key, ts)"
            )
            self._ensured = True

    def check(self, tier: str, key: str, limit: int, window: int) -> Tuple[bool, int]:
        from .database import transaction

        now = time.time()
        cutoff = now - window
        self._max_window = max(self._max_window, window)
        with self._db().connection() as conn:
            self._ensure(conn)
            with transaction(conn):
                # Periodic global sweep: expired rows for keys that never
                # return would otherwise accumulate forever.
                mono = time.monotonic()
                if mono - self._last_sweep > SWEEP_INTERVAL_SECONDS:
                    conn.execute(
                        "DELETE FROM rate_limit_events WHERE ts <= ?",
                        (now - self._max_window,),
                    )
                    self._last_sweep = mono
                conn.execute(
                    "DELETE FROM rate_limit_events "
                    "WHERE tier = ? AND bucket_key = ? AND ts <= ?",
                    (tier, key, cutoff),
                )
                rows = conn.execute(
                    "SELECT ts FROM rate_limit_events "
                    "WHERE tier = ? AND bucket_key = ? ORDER BY ts ASC LIMIT 1",
                    (tier, key),
                ).fetchone()
                count = conn.execute(
                    "SELECT COUNT(*) AS n FROM rate_limit_events "
                    "WHERE tier = ? AND bucket_key = ?",
                    (tier, key),
                ).fetchone()["n"]
                if count >= limit and rows is not None:
                    retry_after = max(1, int(window - (now - float(rows["ts"]))) + 1)
                    return False, retry_after
                conn.execute(
                    "INSERT INTO rate_limit_events (tier, bucket_key, ts) "
                    "VALUES (?, ?, ?)",
                    (tier, key, now),
                )
                return True, 0

    def reset(self) -> None:
        with self._db().connection() as conn:
            self._ensure(conn)
            conn.execute("DELETE FROM rate_limit_events")


def make_limiter(backend: str = "memory", database=None) -> RateLimitBackend:
    if backend == "sqlite":
        return SQLiteRateLimiter(database=database)
    if backend == "memory":
        return SlidingWindowLimiter()
    raise ValueError(f"Unknown rate-limit backend: {backend!r} (use 'memory' or 'sqlite')")


# Deprecated process-wide fallback (since 0.6.0a1): App instances own a
# per-app limiter recorded in request.state.  Kept so direct
# ``ratelimit.check(request)`` calls outside an app keep working for one
# pre-release cycle; removal planned for 0.6.0b1.
limiter = SlidingWindowLimiter()


def _identity(request: Request) -> str:
    uid = request.session.get("uid")
    if isinstance(uid, int):
        return f"user:{uid}"
    return f"ip:{request.client_host}"


def check(request: Request) -> Optional[Response]:
    config = request.state.get("settings", settings)
    if not config.rate_limit_enabled:
        return None
    auth_prefix = request.state.get("auth_prefix") or AUTH_PREFIX
    if request.path.startswith(auth_prefix):
        tier = "auth"
        limit = config.rate_limit_auth_requests
        window = config.rate_limit_auth_window
    else:
        tier = "general"
        limit = config.rate_limit_requests
        window = config.rate_limit_window
    backend = request.state.get("rate_limiter")
    if backend is None:
        warnings.warn(
            "ratelimit.check() without request.state['rate_limiter'] uses a "
            "deprecated process-wide limiter (removal planned for 0.6.0b1); "
            "build the app with make_app(rate_limiter=...) instead",
            DeprecationWarning,
            stacklevel=2,
        )
        backend = limiter
    allowed, retry_after = backend.check(tier, _identity(request), limit, window)
    request.state["ratelimit_limit"] = limit
    if allowed:
        return None
    return json_response(
        {"detail": "Too many requests. Please slow down."},
        status=429,
        headers={
            "Retry-After": str(retry_after),
            "X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": "0",
        },
    )
