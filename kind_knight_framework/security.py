"""Security headers and Content-Security-Policy support."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from .web import Request, Response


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


def _values(value: Sequence[str]) -> str:
    return " ".join(value)


@dataclass(frozen=True)
class CspConfig:
    """A structured Content-Security-Policy.

    ``raw_policy`` takes precedence and is useful for importing an existing
    policy from the Checklist app.
    """

    default_src: tuple[str, ...] = ("'self'",)
    script_src: tuple[str, ...] | None = None
    style_src: tuple[str, ...] | None = None
    img_src: tuple[str, ...] | None = None
    font_src: tuple[str, ...] | None = None
    connect_src: tuple[str, ...] | None = None
    media_src: tuple[str, ...] | None = None
    object_src: tuple[str, ...] = ("'none'",)
    frame_src: tuple[str, ...] = ("'none'",)
    frame_ancestors: tuple[str, ...] = ("'none'",)
    base_uri: tuple[str, ...] = ("'self'",)
    form_action: tuple[str, ...] = ("'self'",)
    worker_src: tuple[str, ...] | None = None
    manifest_src: tuple[str, ...] | None = None
    upgrade_insecure_requests: bool = False
    use_nonce: bool = False
    report_only: bool = False
    raw_policy: str | None = None
    extra: Mapping[str, Sequence[str]] = field(default_factory=dict)

    def policy(self, nonce: str | None = None) -> str:
        if self.raw_policy:
            return self.raw_policy

        parts: list[str] = []
        directives = (
            ("default-src", self.default_src),
            ("script-src", self.script_src),
            ("style-src", self.style_src),
            ("img-src", self.img_src),
            ("font-src", self.font_src),
            ("connect-src", self.connect_src),
            ("media-src", self.media_src),
            ("object-src", self.object_src),
            ("frame-src", self.frame_src),
            ("frame-ancestors", self.frame_ancestors),
            ("base-uri", self.base_uri),
            ("form-action", self.form_action),
            ("worker-src", self.worker_src),
            ("manifest-src", self.manifest_src),
        )
        for name, values in directives:
            if values is None and not (name == "script-src" and nonce):
                continue
            items = list(values) if values is not None else ["'self'"]
            if name == "script-src" and nonce:
                items.insert(0, f"'nonce-{nonce}'")
            if not items:
                continue
            parts.append(f"{name} {_values(items)}")

        if self.upgrade_insecure_requests:
            parts.append("upgrade-insecure-requests")
        for name, values in self.extra.items():
            if values:
                parts.append(f"{name} {_values(values)}")
        return "; ".join(parts)


@dataclass(frozen=True)
class SecurityConfig:
    content_type_options: str | None = "nosniff"
    frame_options: str | None = "DENY"
    referrer_policy: str | None = "strict-origin-when-cross-origin"
    permissions_policy: str | None = (
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    )
    cross_origin_opener_policy: str | None = "same-origin"
    cross_origin_resource_policy: str | None = "same-origin"
    hsts: bool = True
    hsts_max_age: int = 31536000
    hsts_include_subdomains: bool = False
    hsts_preload: bool = False
    csp: CspConfig | None = None
    extra: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls, csp_enabled: bool | None = None) -> "SecurityConfig":
        if csp_enabled is None:
            csp_enabled = _flag("CSP_ENABLED", False)

        raw_policy = os.getenv("CSP_POLICY", "").strip()
        csp: CspConfig | None = None
        if raw_policy:
            csp = CspConfig(
                raw_policy=raw_policy,
                report_only=_flag("CSP_REPORT_ONLY", False),
            )
        elif csp_enabled:
            csp = CspConfig(
                use_nonce=_flag("CSP_NONCE", False),
                report_only=_flag("CSP_REPORT_ONLY", False),
            )

        return cls(
            frame_options=os.getenv("FRAME_OPTIONS", "DENY"),
            referrer_policy=os.getenv(
                "REFERRER_POLICY", "strict-origin-when-cross-origin"
            ),
            permissions_policy=os.getenv(
                "PERMISSIONS_POLICY",
                "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
            ),
            hsts=_flag("HSTS_ENABLED", True),
            hsts_max_age=_int("HSTS_MAX_AGE", 31536000),
            hsts_include_subdomains=_flag("HSTS_INCLUDE_SUBDOMAINS", False),
            hsts_preload=_flag("HSTS_PRELOAD", False),
            csp=csp,
        )


class Security:
    def __init__(self, config: SecurityConfig | None = None) -> None:
        self.config = config or SecurityConfig()

    def prepare(self, request: Request) -> None:
        """Create a per-request CSP nonce before handlers render templates."""

        if self.config.csp is not None and self.config.csp.use_nonce:
            request.state["csp_nonce"] = secrets.token_urlsafe(16)

    def apply(
        self, request: Request | None, response: Response
    ) -> Response:
        config = self.config
        headers = response.headers  # case-insensitive writes via response helpers below

        if config.content_type_options:
            response.set_header_default("X-Content-Type-Options", config.content_type_options)
        if config.frame_options:
            response.set_header_default("X-Frame-Options", config.frame_options)
        if config.referrer_policy:
            response.set_header_default("Referrer-Policy", config.referrer_policy)
        if config.permissions_policy:
            response.set_header_default("Permissions-Policy", config.permissions_policy)
        if config.cross_origin_opener_policy:
            response.set_header_default(
                "Cross-Origin-Opener-Policy", config.cross_origin_opener_policy
            )
        if config.cross_origin_resource_policy:
            response.set_header_default(
                "Cross-Origin-Resource-Policy", config.cross_origin_resource_policy
            )

        if config.hsts and request is not None and self._is_https(request):
            value = f"max-age={max(0, config.hsts_max_age)}"
            if config.hsts_include_subdomains:
                value += "; includeSubDomains"
            if config.hsts_preload:
                value += "; preload"
            response.set_header_default("Strict-Transport-Security", value)

        if config.csp is not None:
            nonce = (
                request.state.get("csp_nonce")
                if (request is not None and config.csp.use_nonce)
                else None
            )
            header = (
                "Content-Security-Policy-Report-Only"
                if config.csp.report_only
                else "Content-Security-Policy"
            )
            response.set_header_default(header, config.csp.policy(nonce))

        for name, value in config.extra.items():
            response.set_header_default(name, value)
        return response

    @staticmethod
    def _is_https(request: Request) -> bool:
        if getattr(request, "trusted_proxy", False):
            forwarded = request.header("x-forwarded-proto")
            scheme = forwarded.split(",", 1)[0].strip().lower() if forwarded else ""
            if scheme:
                return scheme == "https"
        return request.scheme == "https"


def install(app: object, config: SecurityConfig | None = None) -> Security:
    security = Security(config)
    setattr(app, "security", security)
    return security
