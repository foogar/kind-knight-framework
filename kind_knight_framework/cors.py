"""CORS middleware helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .web import Request, Response


def _csv(name: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class CorsConfig:
    allow_origins: tuple[str, ...] = ()
    allow_methods: tuple[str, ...] = (
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
    )
    allow_headers: tuple[str, ...] = (
        "Content-Type",
        "X-CSRF-Token",
        "Authorization",
    )
    expose_headers: tuple[str, ...] = ()
    allow_credentials: bool = False
    max_age: int = 600

    @classmethod
    def from_env(cls) -> "CorsConfig":
        return cls(
            allow_origins=_csv("CORS_ORIGINS"),
            allow_methods=_csv(
                "CORS_METHODS",
                ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"),
            ),
            allow_headers=_csv(
                "CORS_HEADERS", ("Content-Type", "X-CSRF-Token", "Authorization")
            ),
            expose_headers=_csv("CORS_EXPOSE_HEADERS"),
            allow_credentials=_flag("CORS_ALLOW_CREDENTIALS", False),
            max_age=_int("CORS_MAX_AGE", 600),
        )


class Cors:
    def __init__(self, config: CorsConfig | None = None) -> None:
        self.config = config or CorsConfig()

    def _origin(self, request: Request) -> str:
        return request.header("origin")

    def _allowed(self, origin: str) -> bool:
        if not origin:
            return False
        origins = self.config.allow_origins
        return "*" in origins or origin in origins

    def _allow_origin_value(self, origin: str) -> str:
        if "*" in self.config.allow_origins and not self.config.allow_credentials:
            return "*"
        return origin

    def _add_vary(self, response: Response, value: str = "Origin") -> None:
        current = response.header("Vary")
        if not current:
            response.set_header("Vary", value)
        elif value.lower() not in {part.strip().lower() for part in current.split(",")}:
            response.set_header("Vary", f"{current}, {value}")

    def apply(self, request: Request, response: Response) -> Response:
        origin = self._origin(request)
        if not self._allowed(origin):
            return response
        response.set_header(
            "Access-Control-Allow-Origin", self._allow_origin_value(origin)
        )
        if self.config.allow_credentials:
            response.set_header("Access-Control-Allow-Credentials", "true")
        if self.config.expose_headers:
            response.set_header(
                "Access-Control-Expose-Headers",
                ", ".join(self.config.expose_headers),
            )
        self._add_vary(response)
        return response

    def preflight(self, request: Request) -> Response | None:
        if request.method != "OPTIONS":
            return None
        requested_method = request.header("access-control-request-method")
        if not requested_method:
            return None
        origin = self._origin(request)
        if not self._allowed(origin):
            return Response(status=204)
        if requested_method.upper() not in {
            method.upper() for method in self.config.allow_methods
        }:
            return Response(status=204)

        response = Response(status=204)
        response.set_header(
            "Access-Control-Allow-Origin", self._allow_origin_value(origin)
        )
        response.set_header(
            "Access-Control-Allow-Methods", ", ".join(self.config.allow_methods)
        )
        response.set_header(
            "Access-Control-Allow-Headers", ", ".join(self.config.allow_headers)
        )
        if self.config.allow_credentials:
            response.set_header("Access-Control-Allow-Credentials", "true")
        response.set_header("Access-Control-Max-Age", str(self.config.max_age))
        self._add_vary(response)
        return response


def install(app: Any, config: CorsConfig | None = None) -> Cors:
    cors = Cors(config)
    app.cors = cors
    return cors
