"""Kind Knight Framework.

Core primitives are imported eagerly; optional feature modules are resolved
lazily so importing the package stays cheap.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

from ._version import __version__

from ._lazy import MissingOptionalDependency
from .app import App, make_app
from .auth import (
    check_origin,
    end_session,
    load_session,
    require_csrf,
    session_user_id,
    start_session,
)
from .config import Settings, settings
from .database import (
    Database,
    connection,
    get_user,
    init_db,
    transaction,
    user_by_email,
)
from .ratelimit import RateLimitBackend, SQLiteRateLimiter, SlidingWindowLimiter
from .ratelimit import check as rate_limit_check
from .router import (
    Router,
    WebSocket,
    WebSocketDisconnect,
    clear_routes,
    dispatch,
    route,
    websocket,
    websocket_dispatch,
)
from .security import CspConfig, Security, SecurityConfig
from .static import serve_static
from .testing import TestClient, TestResponse
from .web import (
    HTTPError,
    Request,
    Response,
    UploadedFile,
    html_response,
    json_response,
    no_content,
    redirect,
    text_response,
)

__all__ = [
    "App",
    "CspConfig",
    "Database",
    "HTTPError",
    "MissingOptionalDependency",
    "RateLimitBackend",
    "Request",
    "Response",
    "Router",
    "SQLiteRateLimiter",
    "Security",
    "SecurityConfig",
    "Settings",
    "TestClient",
    "TestResponse",
    "UploadedFile",
    "SlidingWindowLimiter",
    "WebSocket",
    "WebSocketDisconnect",
    "__version__",
    "check_origin",
    "clear_routes",
    "connection",
    "dispatch",
    "end_session",
    "get_user",
    "html_response",
    "init_db",
    "json_response",
    "load_session",
    "make_app",
    "no_content",
    "rate_limit_check",
    "redirect",
    "require_csrf",
    "route",
    "serve_static",
    "session_user_id",
    "settings",
    "start_session",
    "text_response",
    "transaction",
    "user_by_email",
    "websocket",
    "websocket_dispatch",
]

_OPTIONAL_MODULES = {
    "cache",
    "cors",
    "health",
    "logger",
    "sessions",
    "templates",
}

if TYPE_CHECKING:  # pragma: no cover - helps editors without runtime imports
    from . import cache, cors, health, logger, sessions, templates  # noqa: F401


def __getattr__(name: str):
    if name in _OPTIONAL_MODULES:
        module = importlib.import_module(f".{name}", __name__)
        globals()[name] = module
        return module
    if name == "providers":
        module = importlib.import_module(".auth.providers", __name__)
        globals()[name] = module
        return module
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _OPTIONAL_MODULES | {"providers"})
