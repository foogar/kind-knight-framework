"""Request/response primitives for the framework."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import parse_qs


def _is_trusted_proxy(peer: str, trusted_proxies: Iterable[str]) -> bool:
    for entry in trusted_proxies:
        entry = entry.strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                if ipaddress.ip_address(peer) in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        elif peer == entry:
            return True
    return False


def resolve_client_host(
    scope: dict, headers: dict[str, str], trusted_proxies: Iterable[str] = ()
) -> tuple[str, bool]:
    """Return ``(client_host, via_trusted_proxy)`` for an ASGI scope.

    ``X-Forwarded-For`` is honoured only when the direct peer is a
    configured trusted proxy; otherwise the peer address is used as-is, so
    clients cannot spoof their identity by sending the header themselves.
    Behind Cloudflare, ``CF-Connecting-IP`` (set by Cloudflare itself) is
    preferred over ``X-Forwarded-For`` when present, again only from a
    trusted peer.
    """

    client = scope.get("client")
    peer = client[0] if client else "unknown"
    if not _is_trusted_proxy(peer, trusted_proxies):
        return peer, False
    cf_connecting = headers.get("cf-connecting-ip", "").split(",", 1)[0].strip()
    if cf_connecting:
        return cf_connecting, True
    forwarded = headers.get("x-forwarded-for", "")
    first = forwarded.split(",", 1)[0].strip()
    return (first or peer), True


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    cookies: dict[str, str]
    body: bytes
    client_host: str
    scheme: str
    session: dict[str, Any] = field(default_factory=dict)
    user: dict[str, Any] | None = None
    state: dict[str, Any] = field(default_factory=dict)
    params: dict[str, str] = field(default_factory=dict)
    trusted_proxy: bool = False

    @classmethod
    def from_scope(cls, scope: dict, body: bytes, trusted_proxies: Iterable[str] = ()) -> "Request":
        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1")
            if name in headers:
                separator = "; " if name == "cookie" else ", "
                headers[name] = f"{headers[name]}{separator}{value}"
            else:
                headers[name] = value
        client_host, trusted = resolve_client_host(scope, headers, trusted_proxies)
        return cls(
            method=scope.get("method", "GET").upper(),
            path=scope.get("path", "/"),
            query=parse_qs(scope.get("query_string", b"").decode("latin-1")),
            headers=headers,
            cookies=parse_cookie_header(headers.get("cookie", "")),
            body=body,
            client_host=client_host,
            scheme=scope.get("scheme", "http"),
            trusted_proxy=trusted,
        )

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";", 1)[0].strip().lower()

    @property
    def host(self) -> str:
        return self.header("host") or "localhost"

    def query_one(self, name: str, default: str = "") -> str:
        values = self.query.get(name)
        return values[-1] if values else default

    def json(self) -> Any:
        if not self.body:
            raise HTTPError(400, "A JSON body is required")
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPError(400, "Malformed JSON body") from None

    def form(self) -> dict[str, str]:
        """Parse an ``application/x-www-form-urlencoded`` body.

        Only the common HTML form encoding is supported.  Multipart forms can be
        added later without changing this API.
        """

        if self.content_type != "application/x-www-form-urlencoded":
            raise HTTPError(415, "Unsupported form content type")
        try:
            text = self.body.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPError(400, "Malformed form body") from None
        parsed = parse_qs(text, keep_blank_values=True)
        return {key: values[-1] for key, values in parsed.items()}


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)

    def header(self, name: str, default: str = "") -> str:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return default

    def set_header(self, name: str, value: str) -> None:
        """Set a header, replacing any existing case-variant first."""

        lowered = name.lower()
        for key in [k for k in self.headers if k.lower() == lowered]:
            del self.headers[key]
        self.headers[name] = value

    def set_header_default(self, name: str, value: str) -> None:
        """Set a header only when no case-variant is already present."""

        if self.header(name) == "":
            self.headers[name] = value

    def clone(self) -> "Response":
        """Return an independent copy (used by the response cache)."""

        return Response(
            status=self.status,
            body=bytes(self.body),
            headers=dict(self.headers),
            cookies=list(self.cookies),
        )

    def set_cookie(
        self,
        name: str,
        value: str,
        *,
        max_age: int | None = None,
        path: str = "/",
        secure: bool = False,
        http_only: bool = True,
        same_site: str = "Lax",
    ) -> None:
        parts = [f"{name}={value}", f"Path={path}"]
        if max_age is not None:
            parts.append(f"Max-Age={int(max_age)}")
        if http_only:
            parts.append("HttpOnly")
        if secure:
            parts.append("Secure")
        if same_site:
            parts.append(f"SameSite={same_site}")
        self.cookies.append("; ".join(parts))

    def delete_cookie(
        self, name: str, *, path: str = "/", secure: bool = False
    ) -> None:
        self.set_cookie(name, "", max_age=0, path=path, secure=secure)


class HTTPError(Exception):
    def __init__(self, status: int, detail: str, headers: dict[str, str] | None = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.headers = headers or {}


def parse_cookie_header(raw: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in raw.split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            cookies[name] = value.strip()
    return cookies


# Convenience responses


def json_response(
    data: Any, status: int = 200, headers: dict[str, str] | None = None
) -> Response:
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    merged = {"Content-Type": "application/json; charset=utf-8"}
    if headers:
        merged.update(headers)
    return Response(status=status, body=body, headers=merged)


def text_response(
    text: str, status: int = 200, content_type: str = "text/plain; charset=utf-8"
) -> Response:
    return Response(
        status=status, body=text.encode("utf-8"), headers={"Content-Type": content_type}
    )


def html_response(html: str, status: int = 200) -> Response:
    return Response(
        status=status,
        body=html.encode("utf-8"),
        headers={"Content-Type": "text/html; charset=utf-8"},
    )


def redirect(url: str, status: int = 303) -> Response:
    return Response(status=status, headers={"Location": url})


def no_content() -> Response:
    return Response(status=204)
