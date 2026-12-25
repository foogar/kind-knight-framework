"""Signed-cookie sessions and CSRF helpers."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from typing import Any, Dict
from urllib.parse import urlsplit

from ..config import Settings, settings as default_settings
from ..web import HTTPError, Request, Response

MAX_COOKIE_LENGTH = 4096


def _config_for(
    request: Request | None = None, config: Settings | None = None
) -> Settings:
    if config is not None:
        return config
    if request is not None:
        return request.state.get("settings", default_settings)
    return default_settings


# Signed cookie handling


def sign_json(payload: Dict[str, Any], *, config: Settings | None = None) -> str:
    import json

    cfg = config or default_settings
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return f"{_b64encode(raw)}.{_b64encode(_signature(raw, cfg.session_secret))}"


def unsign_json(
    token: str, *, config: Settings | None = None
) -> Dict[str, Any] | None:
    if not token or len(token) > MAX_COOKIE_LENGTH:
        return None
    cfg = config or default_settings
    try:
        payload_part, signature_part = token.split(".", 1)
        raw = _b64decode(payload_part)
        signature = _b64decode(signature_part)
    except (ValueError, TypeError):
        return None
    # Rotation grace: accept signatures from previous secrets so rotating
    # SESSION_SECRET does not instantly log everyone out.  New signatures
    # always use the current secret (see sign_json).
    secrets_to_try = (cfg.session_secret,) + tuple(
        getattr(cfg, "session_secrets_previous", ()) or ()
    )
    if not any(
        hmac.compare_digest(signature, _signature(raw, secret))
        for secret in secrets_to_try
    ):
        return None
    try:
        import json

        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _b64encode(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    import base64

    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _signature(payload: bytes, secret: str) -> bytes:
    import hashlib

    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()


# Session helpers


def _session_store(request: Request | None = None):
    """Return the app's server-side store, if one was installed.

    Per-app resolution wins: when ``App`` handled the request it records its
    own store (possibly ``None``) in ``request.state``.  The module-global
    store installed by ``sessions.install`` is only a legacy fallback for
    code calling these helpers outside an app request.
    """

    if request is not None and "session_store" in request.state:
        return request.state["session_store"]
    from ..sessions import get_store

    return get_store()


def _database_for(request: Request | None = None):
    if request is not None and "database" in request.state:
        return request.state["database"]
    # Outside an app request (direct helper calls): bind a Database to the
    # request's settings rather than a process-wide singleton.
    from ..database import Database

    return Database(_config_for(request))


# Short-TTL epoch cache: avoids a DB hit on every authenticated request.
# Revocation via bump_session_epoch invalidates immediately in-process;
# other processes see the bump within the TTL (default 5s, 0 disables).
_epoch_cache: dict[tuple[str, int], tuple[int, float]] = {}
_epoch_cache_lock = threading.Lock()


def _invalidate_epoch_cache(db_path: str | None = None, uid: int | None = None) -> None:
    with _epoch_cache_lock:
        if db_path is None and uid is None:
            _epoch_cache.clear()
            return
        for key in [
            k
            for k in _epoch_cache
            if (db_path is None or k[0] == db_path) and (uid is None or k[1] == uid)
        ]:
            del _epoch_cache[key]


def load_session(request: Request, *, validate_epoch: bool = True) -> None:
    store = _session_store(request)
    if store is not None:
        payload = store.load(request)
        if payload:
            request.session = payload
        return

    cfg = _config_for(request)
    token = request.cookies.get(cfg.cookie_name, "")
    payload = unsign_json(token, config=cfg)
    if not payload:
        return
    if int(payload.get("exp", 0)) <= int(time.time()):
        return
    if not isinstance(payload.get("uid"), int):
        return
    if validate_epoch:
        db = _database_for(request)
        ttl = int(getattr(cfg, "session_epoch_cache_ttl", 0) or 0)
        key = (db.db_path, int(payload["uid"]))
        expected: int | None = None
        now_mono = time.monotonic()
        if ttl > 0:
            with _epoch_cache_lock:
                cached = _epoch_cache.get(key)
                if cached and cached[1] > now_mono:
                    expected = cached[0]
        if expected is None:
            expected = db.session_epoch(payload["uid"])
            if ttl > 0 and expected is not None:
                with _epoch_cache_lock:
                    _epoch_cache[key] = (int(expected), now_mono + ttl)
        if expected is None or int(payload.get("epoch", 0)) != int(expected):
            return
    request.session = payload


def start_session(
    response: Response,
    user_id: int,
    *,
    ttl: int | None = None,
    epoch: int = 0,
    config: Settings | None = None,
    request: Request | None = None,
) -> None:
    cfg = config or (request.state.get("settings") if request else None) or default_settings
    store = _session_store(request)
    if store is not None:
        store.create(response, user_id, ttl=ttl)
        return

    ttl = cfg.session_max_age if ttl is None else max(1, int(ttl))
    now = int(time.time())
    payload = {
        "uid": int(user_id),
        "csrf": secrets.token_urlsafe(32),
        "iat": now,
        "exp": now + ttl,
        "epoch": int(epoch),
    }
    response.set_cookie(
        cfg.cookie_name,
        sign_json(payload, config=cfg),
        max_age=ttl,
        secure=cfg.session_cookie_secure,
        same_site=cfg.session_cookie_samesite,
    )


def end_session(
    response: Response,
    request: Request | None = None,
    *,
    config: Settings | None = None,
) -> None:
    cfg = _config_for(request, config)
    store = _session_store(request)
    if store is not None:
        if request is not None:
            store.destroy(request, response)
        else:
            response.delete_cookie(
                store.cookie_name, secure=cfg.session_cookie_secure
            )
        return
    response.delete_cookie(cfg.cookie_name, secure=cfg.session_cookie_secure)


def session_user_id(request: Request) -> int | None:
    uid = request.session.get("uid")
    return uid if isinstance(uid, int) else None


# CSRF


def _csrf_token(request: Request) -> str:
    token = request.header("x-csrf-token")
    if token:
        return token
    content_type = request.content_type
    if content_type.startswith("multipart/"):
        try:
            return request.form().get("csrf", "")
        except HTTPError:
            return ""
    if content_type == "application/x-www-form-urlencoded":
        try:
            return request.form().get("csrf", "")
        except HTTPError:
            return ""
    if content_type == "application/json" and request.body:
        try:
            data = request.json()
        except HTTPError:
            return ""
        if isinstance(data, dict):
            value = data.get("csrf", "")
            return value if isinstance(value, str) else ""
    return ""


def check_origin(
    request: Request, *, allowed_origins: tuple[str, ...] = ()
) -> None:
    """Reject writes whose browser metadata says they came from elsewhere.

    ``Origin`` is authoritative when present. ``Sec-Fetch-Site`` catches
    same-site but cross-origin requests (for example a sibling subdomain) that
    a plain CSRF token would otherwise allow. Requests from non-browser clients
    have neither header and are left to the token check.
    """

    origin = request.header("origin")
    allowed = bool(origin and origin in allowed_origins)
    if origin and not allowed:
        parsed = urlsplit(origin)
        if getattr(request, "trusted_proxy", False):
            host = request.header("x-forwarded-host") or request.host
        else:
            host = request.host
        host = host.split(",", 1)[0].strip()
        if not parsed.netloc or parsed.netloc.lower() != host.lower():
            raise HTTPError(403, "Cross-origin request refused")

    fetch_site = request.header("sec-fetch-site")
    if fetch_site and fetch_site not in {"same-origin", "none"} and not allowed:
        raise HTTPError(403, "Cross-origin request refused")


def require_csrf(
    request: Request,
    *,
    verify_origin: bool = True,
    allowed_origins: tuple[str, ...] = (),
) -> None:
    token = _csrf_token(request)
    expected = request.session.get("csrf", "")
    if not expected or not token or not hmac.compare_digest(token, expected):
        raise HTTPError(403, "Invalid or missing CSRF token")
    if verify_origin:
        check_origin(request, allowed_origins=allowed_origins)
