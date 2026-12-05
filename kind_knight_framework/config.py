"""Configuration for the framework.

Settings are loaded from the environment once at import time, but ``Settings``
can also be constructed directly (or via :meth:`Settings.from_env`) and passed
to :func:`kind_knight_framework.app.make_app`.  This keeps tests and
multi-app processes from being forced to share one global configuration.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def load_env_file(path: Path) -> None:
    """Load simple ``KEY=VALUE`` pairs without overwriting existing vars."""

    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


# Package-level defaults first, then the working directory (app) can override.
load_env_file(BASE_DIR / ".env")
load_env_file(Path.cwd() / ".env")


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= minimum else default


SESSION_MAX_AGE = _int("SESSION_MAX_AGE", 60 * 60 * 24 * 14)


@dataclass(frozen=True)
class Settings:
    base_dir: Path
    app_dir: Path
    database_path: Path
    session_secret: str
    session_max_age: int
    session_cookie_secure: bool
    session_cookie_samesite: str
    csp_enabled: bool
    dev_auth_enabled: bool
    public_base_url: str
    rate_limit_enabled: bool
    rate_limit_requests: int
    rate_limit_window: int
    rate_limit_auth_requests: int
    rate_limit_auth_window: int
    host: str
    port: int
    static_dir: Path
    templates_dir: Path

    @property
    def cookie_name(self) -> str:
        return "__Host-kk_session" if self.session_cookie_secure else "kk_session"

    def validate(self) -> None:
        """Fail fast on insecure configuration outside explicit dev mode."""

        if not self.session_secret and not self.dev_auth_enabled:
            raise RuntimeError(
                "SESSION_SECRET must be set (or DEV_AUTH_ENABLED=1 for local "
                "development). Signing sessions with an empty key is unsafe."
            )

    @classmethod
    def from_env(cls, app_dir: Path | None = None) -> "Settings":
        app_dir = Path(app_dir) if app_dir is not None else Path.cwd()
        return cls(
            base_dir=BASE_DIR,
            app_dir=app_dir,
            database_path=Path(os.getenv("DATABASE_PATH", str(app_dir / "app.db"))),
            session_secret=os.getenv("SESSION_SECRET", ""),
            session_max_age=_int("SESSION_MAX_AGE", SESSION_MAX_AGE),
            session_cookie_secure=_flag("SESSION_COOKIE_SECURE", False),
            session_cookie_samesite={
                "lax": "Lax",
                "strict": "Strict",
                "none": "None",
            }.get(os.getenv("SESSION_COOKIE_SAMESITE", "lax").strip().lower(), "Lax"),
            csp_enabled=_flag("CSP_ENABLED", False),
            dev_auth_enabled=_flag("DEV_AUTH_ENABLED", False),
            public_base_url=os.getenv("PUBLIC_BASE_URL", ""),
            rate_limit_enabled=_flag("RATE_LIMIT_ENABLED", True),
            rate_limit_requests=_int("RATE_LIMIT_REQUESTS", 600),
            rate_limit_window=_int("RATE_LIMIT_WINDOW", 60),
            rate_limit_auth_requests=_int("RATE_LIMIT_AUTH_REQUESTS", 20),
            rate_limit_auth_window=_int("RATE_LIMIT_AUTH_WINDOW", 60),
            host=os.getenv("HOST", "127.0.0.1"),
            port=_int("PORT", 8000),
            static_dir=Path(os.getenv("STATIC_DIR", str(app_dir / "static"))),
            templates_dir=Path(os.getenv("TEMPLATES_DIR", str(app_dir / "templates"))),
        )


settings = Settings.from_env()
