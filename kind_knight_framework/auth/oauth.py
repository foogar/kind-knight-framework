"""OAuth login, linking, and logout routes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Any
from urllib.parse import urlsplit

from .. import database
from ..config import settings
from ..router import Router
from ..web import HTTPError, Request, Response, json_response, redirect
from . import (
    end_session,
    require_csrf,
    session_user_id,
    sign_json,
    start_session,
    unsign_json,
)
from .providers import (
    OAuthIdentity,
    OAuthNotConfigured,
    available_providers,
    get_provider,
    provider_names,
)

STATE_COOKIE = "kk_oauth_state"
VERIFIER_COOKIE = "kk_oauth_verifier"
INTENT_COOKIE = "kk_oauth_intent"
NEXT_COOKIE = "kk_oauth_next"
COOKIE_TTL = 600
_prefix = "/auth"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_verifier() -> str:
    return secrets.token_urlsafe(48)


def make_challenge(verifier: str) -> str:
    return _b64(hashlib.sha256(verifier.encode("ascii")).digest())


def _base_url(request: Request) -> str:
    config = request.state.get("settings", settings)
    if config.public_base_url:
        return config.public_base_url.rstrip("/")
    trusted = getattr(request, "trusted_proxy", False)
    scheme = (
        (request.header("x-forwarded-proto").split(",", 1)[0].strip() or request.scheme)
        if trusted
        else request.scheme
    )
    host = (
        (request.header("x-forwarded-host").split(",", 1)[0].strip() or request.host)
        if trusted
        else request.host
    )
    return f"{scheme}://{host}"


def _prefix_for_request(request: Request) -> str:
    """Derive the OAuth mount prefix from the request path.

    This avoids relying on the module-global ``_prefix`` when several apps
    mount OAuth at different prefixes in one process.
    """

    path = request.path.rstrip("/") or "/"
    parts = [part for part in path.split("/") if part]
    if len(parts) >= 2 and parts[-1] in {"login", "callback"}:
        prefix = "/" + "/".join(parts[:-2])
        return prefix or "/auth"
    if parts and parts[-1] == "providers":
        prefix = "/" + "/".join(parts[:-1])
        return prefix or "/auth"
    return _prefix


def _redirect_uri(request: Request, provider_name: str, configured: str) -> str:
    return configured or f"{_base_url(request)}{_prefix_for_request(request)}/{provider_name}/callback"


def _safe_next(value: str | None) -> str:
    """Only allow a local absolute path as a post-login destination.

    Rejects scheme-relative URLs, backslashes and control characters so an
    invite or login link cannot become an open redirect.
    """

    if not value:
        return "/"
    value = value.strip()
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    if "\\" in value or any(ord(char) < 32 for char in value):
        return "/"
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc:
        return "/"
    return value


def _set_oauth_cookie(
    response: Response, name: str, value: str, *, secure: bool, path: str = "/auth"
) -> None:
    response.set_cookie(
        name,
        value,
        max_age=COOKIE_TTL,
        path=path or "/auth",
        secure=secure,
        same_site="Lax",
    )


def _clear_oauth_cookies(
    response: Response, request: Request | None = None
) -> None:
    config = request.state.get("settings", settings) if request is not None else settings
    path = _prefix_for_request(request) if request is not None else _prefix
    for name in (STATE_COOKIE, VERIFIER_COOKIE, INTENT_COOKIE, NEXT_COOKIE):
        response.delete_cookie(
            name, path=path, secure=config.session_cookie_secure
        )


def _home_for(request: Request) -> str:
    home = request.state.get("oauth_home") if request is not None else None
    return home if isinstance(home, str) and home else "/"


def _provider_or_404(name: str):
    try:
        return get_provider(name)
    except OAuthNotConfigured as exc:
        raise HTTPError(404, str(exc)) from exc


async def providers_handler(request: Request) -> Response:
    return json_response(
        {
            "providers": available_providers(_base_url(request)),
            "known": provider_names(),
        }
    )


async def login(request: Request) -> Response:
    name = request.params["provider"].lower()
    provider = _provider_or_404(name)
    state = secrets.token_urlsafe(24)
    verifier = make_verifier()
    challenge = make_challenge(verifier) if provider.supports_pkce else ""
    redirect_uri = _redirect_uri(request, name, provider.config.redirect_uri)
    next_url = _safe_next(request.query_one("next"))
    intent = (
        "link"
        if request.query_one("link") in {"1", "true", "yes"}
        and session_user_id(request) is not None
        else "login"
    )
    response = redirect(provider.authorize_url(state, challenge, redirect_uri))
    config = request.state.get("settings", settings)
    secure = config.session_cookie_secure
    prefix = _prefix_for_request(request)
    _set_oauth_cookie(response, STATE_COOKIE, state, secure=secure, path=prefix)
    if provider.supports_pkce:
        _set_oauth_cookie(
            response, VERIFIER_COOKIE, verifier, secure=secure, path=prefix
        )
    _set_oauth_cookie(response, INTENT_COOKIE, intent, secure=secure, path=prefix)
    if next_url != "/":
        _set_oauth_cookie(
            response,
            NEXT_COOKIE,
            sign_json({"next": next_url}, config=config),
            secure=secure,
            path=prefix,
        )
    else:
        response.delete_cookie(NEXT_COOKIE, path=prefix, secure=secure)
    return response


def _db_for(request: Request):
    db = request.state.get("database") if request is not None else None
    if db is not None:
        return db
    # Outside an app request: bind a Database to the request's settings
    # instead of a process-wide singleton.
    config = request.state.get("settings", settings) if request is not None else settings
    return database.Database(config)


def _resolve_user(
    request: Request, provider: Any, identity: OAuthIdentity
) -> int:
    db = _db_for(request)
    intent = request.cookies.get(INTENT_COOKIE, "login")
    if intent == "link":
        uid = session_user_id(request)
        if uid is None:
            raise HTTPError(401, "Sign in before linking an account")
        existing = db.find_oauth_account(identity.provider, identity.subject)
        if existing and int(existing["user_id"]) != uid:
            raise HTTPError(
                409, "That provider account is already linked to another user"
            )
        try:
            db.link_account(uid, identity)
        except database.OAuthAccountConflict as exc:
            raise HTTPError(409, str(exc)) from exc
        return uid

    account = db.find_oauth_account(identity.provider, identity.subject)
    if account:
        db.touch_oauth_login(account["id"])
        db.link_account(int(account["user_id"]), identity)
        return int(account["user_id"])

    # Auto-link by email only under an explicit policy: either the provider
    # asserted a verified email and the app trusts it, or the app explicitly
    # opted into linking by unverified emails (e.g. Facebook, by explicit policy).
    # ``email_verified`` itself is never synthesized from app policy.
    verified_link = bool(
        identity.email
        and identity.email_verified
        and provider.config.trust_email
    )
    unverified_link = bool(
        identity.email
        and not identity.email_verified
        and getattr(provider.config, "allow_unverified_email_linking", False)
    )
    if verified_link or unverified_link:
        user = db.user_by_verified_email(identity.email)  # type: ignore[arg-type]
        if user:
            try:
                db.link_account(int(user["id"]), identity)
            except database.OAuthAccountConflict as exc:
                raise HTTPError(409, str(exc)) from exc
            return int(user["id"])

    canonical_email = (
        identity.email
        if identity.email
        and (identity.email_verified or unverified_link)
        else None
    )
    # If this email already belongs to another account and the provider is not
    # trusted for auto-linking, start a separate account rather than silently
    # attaching to the existing one.
    if canonical_email and db.user_by_verified_email(canonical_email):
        canonical_email = None
    uid = db.create_user(canonical_email, identity.name)
    try:
        db.link_account(uid, identity)
    except database.OAuthAccountConflict as exc:
        # Another request created the identity between our lookup and insert.
        existing = db.find_oauth_account(identity.provider, identity.subject)
        if existing:
            return int(existing["user_id"])
        raise HTTPError(409, str(exc)) from exc
    return uid


async def callback(request: Request) -> Response:
    name = request.params["provider"].lower()
    provider = _provider_or_404(name)

    error = request.query_one("error")
    if error:
        detail = request.query_one("error_description") or error
        raise HTTPError(400, f"OAuth provider returned an error: {detail}")

    state = request.query_one("state")
    expected_state = request.cookies.get(STATE_COOKIE, "")
    if (
        not state
        or not expected_state
        or not hmac.compare_digest(state, expected_state)
    ):
        raise HTTPError(400, "Invalid or missing OAuth state")

    code = request.query_one("code")
    if not code:
        raise HTTPError(400, "Missing authorization code")

    verifier = request.cookies.get(VERIFIER_COOKIE, "")
    redirect_uri = _redirect_uri(request, name, provider.config.redirect_uri)
    try:
        tokens = await provider.exchange_code(code, verifier, redirect_uri)
        identity = await provider.fetch_identity(tokens["access_token"])
    except Exception as exc:
        raise HTTPError(400, "OAuth token exchange failed") from exc
    user_id = _resolve_user(request, provider, identity)

    raw_next = request.cookies.get(NEXT_COOKIE, "")
    next_payload = (
        unsign_json(raw_next, config=request.state.get("settings"))
        if raw_next
        else None
    )
    next_url = (
        _safe_next(next_payload.get("next"))
        if next_payload and next_payload.get("next")
        else _home_for(request)
    )

    epoch = _db_for(request).session_epoch(user_id) or 0
    response = redirect(next_url)
    start_session(
        response,
        user_id,
        epoch=epoch,
        config=request.state.get("settings"),
        request=request,
    )
    _clear_oauth_cookies(response, request)
    return response


async def logout(request: Request) -> Response:
    if request.session:
        require_csrf(request)
    response = redirect(_home_for(request))
    end_session(response, request)
    return response


async def logout_all(request: Request) -> Response:
    uid = session_user_id(request)
    if uid is None:
        raise HTTPError(401, "Not signed in")
    require_csrf(request)
    _db_for(request).bump_session_epoch(uid)
    from ..sessions import get_store

    store = (
        request.state["session_store"]
        if "session_store" in request.state
        else get_store()
    )
    if store is not None:
        store.revoke_all(uid)
    response = redirect(_home_for(request))
    end_session(response, request)
    return response


async def unlink(request: Request) -> Response:
    uid = session_user_id(request)
    if uid is None:
        raise HTTPError(401, "Not signed in")
    require_csrf(request)
    db = _db_for(request)
    provider = request.params["provider"].lower()
    accounts = db.list_oauth_accounts(uid)
    if len(accounts) <= 1:
        raise HTTPError(400, "Cannot unlink the last login method")
    if not db.unlink_account(uid, provider):
        raise HTTPError(404, "That provider is not linked")
    return redirect(_home_for(request))


async def me(request: Request) -> Response:
    uid = session_user_id(request)
    if uid is None:
        raise HTTPError(401, "Not signed in")
    db = _db_for(request)
    user = db.get_user(uid)
    if user is None:
        raise HTTPError(401, "Not signed in")
    return json_response(
        {
            "user": user,
            "accounts": [
                {
                    "provider": account["provider"],
                    "email": account["email"],
                    "email_verified": bool(account["email_verified"]),
                }
                for account in db.list_oauth_accounts(uid)
            ],
        }
    )


def register_routes(prefix: str = "/auth", router: Router | None = None) -> None:
    """Register the OAuth routes on ``router`` (required; use ``install(app)``)."""

    if router is None:
        raise ValueError("register_routes requires a Router; use install(app) instead")
    target = router
    prefix = prefix.rstrip("/") or "/auth"
    target.route("GET", rf"{prefix}/providers")(providers_handler)
    target.route("GET", rf"{prefix}/(?P<provider>[a-z]+)/login")(login)
    target.route("GET", rf"{prefix}/(?P<provider>[a-z]+)/callback")(callback)
    target.route("POST", rf"{prefix}/logout")(logout)
    target.route("POST", rf"{prefix}/logout-all")(logout_all)
    target.route("POST", rf"{prefix}/unlink/(?P<provider>[a-z]+)")(unlink)
    target.route("GET", rf"{prefix}/me")(me)


def install(app: Any, prefix: str = "/auth", home: str | None = None) -> None:
    router = getattr(app, "router", None)
    if router is None:
        router = Router()
        app.router = router
    register_routes(prefix, router=router)
    clean = prefix.rstrip("/") or "/auth"
    app.oauth_prefix = clean
    app.auth_prefix = clean if clean.endswith("/") else clean + "/"
    if home:
        app.oauth_home = home
