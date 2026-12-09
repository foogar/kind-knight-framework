"""Optional server-side session store for per-device revocation."""

from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any

from .config import settings
from .database import Database, default_database
from .web import Request, Response


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SessionStore:
    def __init__(
        self,
        cookie_name: str | None = None,
        config=None,
        database: Database | None = None,
    ) -> None:
        self.config = config or (database.settings if database else settings)
        self.database = database or default_database()
        self.cookie_name = cookie_name or (
            "__Host-kk_sid" if self.config.session_cookie_secure else "kk_sid"
        )

    def create(
        self,
        response: Response,
        user_id: int,
        *,
        ttl: int | None = None,
        user_agent: str = "",
    ) -> dict[str, Any]:
        ttl = self.config.session_max_age if ttl is None else max(1, int(ttl))
        token = secrets.token_urlsafe(32)
        sid = _hash(token)
        csrf = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.database.connection() as conn:
            conn.execute(
                """
                INSERT INTO sessions
                    (id, user_id, csrf, expires_at, last_seen, user_agent)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (sid, user_id, csrf, now + ttl, now, user_agent),
            )
        response.set_cookie(
            self.cookie_name,
            token,
            max_age=ttl,
            secure=self.config.session_cookie_secure,
            same_site=self.config.session_cookie_samesite,
        )
        return {"uid": user_id, "csrf": csrf, "sid": sid}

    def load(self, request: Request) -> dict[str, Any] | None:
        token = request.cookies.get(self.cookie_name, "")
        if not token:
            return None
        sid = _hash(token)
        now = int(time.time())
        with self.database.connection() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE id = ? AND expires_at > ?",
                (sid, now),
            ).fetchone()
            if not row:
                return None
            # Avoid a write on every request; last_seen is coarse-grained.
            if now - int(row["last_seen"]) > 60:
                conn.execute(
                    "UPDATE sessions SET last_seen = ? WHERE id = ?", (now, sid)
                )
        return {
            "uid": int(row["user_id"]),
            "csrf": row["csrf"],
            "sid": sid,
            "iat": int(row["last_seen"]),
            "exp": int(row["expires_at"]),
        }

    def destroy(self, request: Request, response: Response) -> None:
        token = request.cookies.get(self.cookie_name, "")
        if token:
            with self.database.connection() as conn:
                conn.execute("DELETE FROM sessions WHERE id = ?", (_hash(token),))
        response.delete_cookie(
            self.cookie_name, secure=self.config.session_cookie_secure
        )

    def cleanup_expired(self) -> int:
        """Delete expired session rows. Returns how many were removed."""

        with self.database.connection() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),)
            )
            return cursor.rowcount

    def revoke_all(self, user_id: int) -> int:
        with self.database.connection() as conn:
            cursor = conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            return cursor.rowcount

    def list(self, user_id: int) -> list[dict[str, Any]]:
        with self.database.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, expires_at, last_seen, user_agent
                FROM sessions WHERE user_id = ? ORDER BY last_seen DESC
                """,
                (user_id,),
            ).fetchall()
            return [dict(row) for row in rows]


_store: SessionStore | None = None


def install(app: Any, store: SessionStore | None = None) -> SessionStore:
    global _store
    if store is None:
        store = SessionStore(
            config=getattr(app, "settings", None),
            database=getattr(app, "database", None),
        )
    _store = store
    app.session_store = _store
    try:
        _store.cleanup_expired()
    except Exception:
        pass
    return _store


def get_store() -> SessionStore | None:
    return _store
