"""Static file serving with ETag caching."""

from __future__ import annotations

import hashlib
import mimetypes
from pathlib import Path
from typing import Optional, Tuple

from .config import settings
from .web import HTTPError, Request, Response

STATIC_DIR = settings.static_dir

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".webmanifest": "application/manifest+json",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}

_static_cache: dict[str, Tuple[int, int, bytes, str]] = {}
MAX_STATIC_CACHE_ENTRIES = 512


def _read_static(
    relative: str, base_dir: Path | None = None
) -> Optional[Tuple[bytes, str, str]]:
    base = (base_dir or settings.static_dir).resolve()
    try:
        target = (base / relative).resolve()
    except OSError:
        return None
    if not target.is_relative_to(base) or not target.is_file():
        return None

    stat = target.stat()
    key = str(target)
    cached = _static_cache.get(key)
    if cached and cached[0] == stat.st_mtime_ns and cached[1] == stat.st_size:
        data, etag = cached[2], cached[3]
    else:
        data = target.read_bytes()
        etag = '"' + hashlib.sha256(data).hexdigest()[:16] + '"'
        if len(_static_cache) >= MAX_STATIC_CACHE_ENTRIES:
            # The cache is a per-process optimisation; drop the oldest
            # quarter rather than growing without bound.
            for stale_key in list(_static_cache)[: MAX_STATIC_CACHE_ENTRIES // 4]:
                del _static_cache[stale_key]
        _static_cache[key] = (stat.st_mtime_ns, stat.st_size, data, etag)

    suffix = target.suffix.lower()
    content_type = CONTENT_TYPES.get(suffix) or mimetypes.guess_type(target.name)[0]
    return data, content_type or "application/octet-stream", etag


def serve_static(
    request: Request,
    relative: str,
    cache_control: str = "public, max-age=86400",
    *,
    base_dir: Path | None = None,
) -> Response:
    found = _read_static(relative, base_dir)
    if found is None:
        raise HTTPError(404, "Not found")
    data, content_type, etag = found
    if request.header("if-none-match") == etag:
        return Response(304, headers={"ETag": etag, "Cache-Control": cache_control})

    headers = {
        "Content-Type": content_type,
        "ETag": etag,
        "Cache-Control": cache_control,
        "Accept-Ranges": "bytes",
    }
    ranged = _apply_range(request, data)
    if ranged is not None:
        status, body, extra_headers = ranged
        headers.update(extra_headers)
        return Response(status=status, body=body, headers=headers)
    return Response(status=200, body=data, headers=headers)


def _apply_range(request: Request, data: bytes):
    """Handle a single ``Range: bytes=...`` request.

    Returns ``(status, body, headers)`` for 206/416, or ``None`` to serve
    the full body (absent, malformed, or multi-range requests).
    """

    raw = request.header("range").strip()
    if not raw.lower().startswith("bytes="):
        return None
    spec = raw[6:].strip()
    if "," in spec:
        return None  # multi-range: fall back to full representation
    size = len(data)
    if size == 0:
        return 416, b"", {"Content-Range": "bytes */0"}
    try:
        if spec.startswith("-"):
            suffix = int(spec[1:])
            if suffix <= 0:
                raise ValueError
            start = max(0, size - suffix)
            end = size - 1
        else:
            start_text, _, end_text = spec.partition("-")
            start = int(start_text)
            end = int(end_text) if end_text.strip() else size - 1
    except ValueError:
        return None
    if start < 0 or start >= size or end < start:
        return 416, b"", {"Content-Range": f"bytes */{size}"}
    end = min(end, size - 1)
    body = data[start : end + 1]
    return 206, body, {"Content-Range": f"bytes {start}-{end}/{size}"}


def clear_static_cache() -> None:
    _static_cache.clear()
