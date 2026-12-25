"""Health-check endpoint."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .web import Request, Response, json_response


@dataclass
class Health:
    path: str = "/health"
    check_db: bool = False

    def response(self, request: Request) -> Response:
        payload: dict[str, Any] = {"status": "ok"}
        if self.check_db:
            try:
                # The app's own database (set by App in request.state).  No
                # process-wide fallback: without one there is nothing trusted
                # to check, so the endpoint reports degraded.
                db = request.state.get("database")
                if db is None:
                    raise RuntimeError("no database bound to request")
                with db.connection() as conn:
                    conn.execute("SELECT 1").fetchone()
                payload["database"] = "ok"
            except Exception:
                payload["status"] = "degraded"
                payload["database"] = "error"
                return json_response(payload, status=503)
        return json_response(payload)


def install(app: Any, *, path: str = "/health", check_db: bool = False) -> Health:
    health = Health(path=path, check_db=check_db)
    app.health = health
    return health
