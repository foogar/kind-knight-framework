"""OAuth 2.0 provider interface and registry."""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from typing import Any

LOGGER = logging.getLogger("kind_knight_framework.oauth")

_jwks_clients: dict[str, Any] = {}
_jwks_lock = threading.Lock()


def _jwks_client(jwt_module: Any, jwks_uri: str) -> Any:
    """Return a cached PyJWKClient (it caches fetched keys internally)."""

    with _jwks_lock:
        client = _jwks_clients.get(jwks_uri)
        if client is None:
            client = jwt_module.PyJWKClient(jwks_uri)
            _jwks_clients[jwks_uri] = client
        return client
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from ..._lazy import lazy_import
from ...config import settings


class OAuthNotConfigured(RuntimeError):
    pass


@dataclass(frozen=True)
class OAuthIdentity:
    provider: str
    subject: str
    email: str | None = None
    email_verified: bool = False
    name: str | None = None
    avatar_url: str | None = None

    @property
    def display_name(self) -> str | None:
        return self.name


@dataclass(frozen=True)
class ProviderConfig:
    client_id: str
    client_secret: str
    redirect_uri: str = ""
    scopes: tuple[str, ...] = ()
    trust_email: bool = False
    # Explicit app policy: allow account linking by an email the provider did
    # not assert as verified.  Kept separate from ``trust_email`` (which gates
    # linking by *verified* emails) so the risk is visible in configuration.
    allow_unverified_email_linking: bool = False
    tenant: str = "common"
    api_version: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret)


def _env(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name)
        if value is not None and value.strip():
            return value.strip()
    return default


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _merge_query(url: str, params: dict[str, str]) -> str:
    parts = urlsplit(url)
    query = dict(parse_qs(parts.query))
    flat = {key: values[-1] for key, values in query.items()}
    flat.update({key: value for key, value in params.items() if value})
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(flat), parts.fragment)
    )


class OAuthProvider:
    name = ""
    authorize_endpoint = ""
    token_endpoint = ""
    userinfo_endpoint = ""
    default_scopes: tuple[str, ...] = ()
    trust_email = False
    allow_unverified_email_linking = False
    supports_pkce = True
    scope_separator = " "
    include_scope_in_token = False
    issuer = ""
    jwks_uri = ""

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config

    @classmethod
    def config_from_env(cls, public_base_url: str = "") -> ProviderConfig:
        upper = cls.name.upper()
        redirect = _env(
            f"OAUTH_{upper}_REDIRECT_URI",
            f"{upper}_REDIRECT_URI",
            default=(
                f"{public_base_url.rstrip('/')}/auth/{cls.name}/callback"
                if public_base_url
                else ""
            ),
        )
        scopes_raw = _env(f"OAUTH_{upper}_SCOPES", f"{upper}_SCOPES")
        scopes = (
            tuple(part.strip() for part in scopes_raw.split(",") if part.strip())
            if scopes_raw
            else cls.default_scopes
        )
        trust = _flag(f"OAUTH_{upper}_TRUST_EMAIL", cls.trust_email)
        allow_unverified = _flag(
            f"OAUTH_{upper}_ALLOW_UNVERIFIED_EMAIL_LINKING",
            cls.allow_unverified_email_linking,
        )
        # Backwards compat: the legacy TRUST_EMAIL switch for Facebook was
        # documented as opting into trusting its (unverifiable) email.  Honour
        # it as the explicit unverified-linking policy, but warn loudly.
        if cls.name == "facebook" and trust:
            allow_unverified = True
        if allow_unverified and cls.name == "facebook":
            LOGGER.warning(
                "OAUTH_FACEBOOK: unverified-email account linking is enabled "
                "(OAUTH_FACEBOOK_TRUST_EMAIL / "
                "OAUTH_FACEBOOK_ALLOW_UNVERIFIED_EMAIL_LINKING). Facebook does "
                "not expose an email-verification flag; linking by email can "
                "attach a Facebook identity to an existing account based on "
                "an unverified address. Keep this off unless you accept that risk."
            )
        return ProviderConfig(
            client_id=_env(f"OAUTH_{upper}_CLIENT_ID", f"{upper}_CLIENT_ID"),
            client_secret=_env(
                f"OAUTH_{upper}_CLIENT_SECRET", f"{upper}_CLIENT_SECRET"
            ),
            redirect_uri=redirect,
            scopes=scopes,
            trust_email=trust,
            allow_unverified_email_linking=allow_unverified,
            tenant=_env(f"OAUTH_{upper}_TENANT", default="common"),
            api_version=_env(
                f"OAUTH_{upper}_API_VERSION", f"{upper}_API_VERSION"
            ),
        )

    def authorize_url(self, state: str, code_challenge: str = "", redirect_uri: str = "") -> str:
        params = {
            "client_id": self.config.client_id,
            "redirect_uri": redirect_uri or self.config.redirect_uri,
            "response_type": "code",
            "scope": self.scope_separator.join(self.config.scopes),
            "state": state,
        }
        if self.supports_pkce and code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        return _merge_query(self.authorize_endpoint, params)

    async def exchange_code(
        self, code: str, code_verifier: str = "", redirect_uri: str = ""
    ) -> dict[str, Any]:
        httpx = lazy_import("httpx", feature="oauth")
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri or self.config.redirect_uri,
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
        }
        if self.supports_pkce and code_verifier:
            data["code_verifier"] = code_verifier
        if self.include_scope_in_token:
            data["scope"] = self.scope_separator.join(self.config.scopes)
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.post(
                self.token_endpoint, data=data, headers={"Accept": "application/json"}
            )
            response.raise_for_status()
            try:
                payload = response.json()
            except ValueError:
                payload = {
                    key: values[-1]
                    for key, values in parse_qs(response.text).items()
                }
        if not payload.get("access_token"):
            raise OAuthNotConfigured("Provider did not return an access token")
        return payload

    async def _get_json(
        self, client: Any, url: str, access_token: str
    ) -> dict[str, Any]:
        response = await client.get(
            url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        )
        response.raise_for_status()
        return response.json()

    async def fetch_identity(self, access_token: str) -> OAuthIdentity:
        httpx = lazy_import("httpx", feature="oauth")
        async with httpx.AsyncClient(timeout=15) as client:
            data = await self._get_json(client, self.userinfo_endpoint, access_token)
        return self._identity(data)

    def verify_id_token(self, token: str, *, nonce: str | None = None) -> dict[str, Any]:
        """Verify an OIDC ``id_token`` (requires the ``oauth-oidc`` extra)."""

        if not self.jwks_uri:
            raise OAuthNotConfigured(
                f"Provider '{self.name}' does not expose an id_token JWKS endpoint"
            )
        jwt = lazy_import("jwt", feature="oauth-oidc")
        signing_key = _jwks_client(jwt, self.jwks_uri).get_signing_key_from_jwt(token)
        options = {"verify_iss": bool(self.issuer), "require": ["exp", "iat", "aud"]}
        kwargs: dict[str, Any] = {
            "algorithms": ["RS256"],
            "audience": self.config.client_id,
            "options": options,
        }
        if self.issuer:
            kwargs["issuer"] = self.issuer
        claims = jwt.decode(token, signing_key.key, **kwargs)
        if nonce is not None and claims.get("nonce") != nonce:
            raise ValueError("OIDC id_token nonce mismatch")
        return claims

    def _identity(self, data: dict[str, Any]) -> OAuthIdentity:
        raise NotImplementedError


PROVIDERS: dict[str, type[OAuthProvider]] = {}


def register_provider(cls: type[OAuthProvider]) -> type[OAuthProvider]:
    PROVIDERS[cls.name] = cls
    return cls


def provider_names() -> list[str]:
    return sorted(PROVIDERS)


def available_providers(public_base_url: str | None = None) -> list[str]:
    base = settings.public_base_url if public_base_url is None else public_base_url
    names = []
    for name, cls in PROVIDERS.items():
        if cls.config_from_env(base).configured:
            names.append(name)
    return sorted(names)


def get_provider(name: str, config: ProviderConfig | None = None) -> OAuthProvider:
    try:
        cls = PROVIDERS[name.lower()]
    except KeyError:
        raise OAuthNotConfigured(f"Unknown OAuth provider: {name}") from None
    config = config or cls.config_from_env(settings.public_base_url)
    if not config.configured:
        raise OAuthNotConfigured(
            f"OAuth provider '{name}' is not configured. Set "
            f"OAUTH_{name.upper()}_CLIENT_ID and OAUTH_{name.upper()}_CLIENT_SECRET."
        )
    return cls(config)


def provider_from_config(name: str, config: ProviderConfig) -> OAuthProvider:
    cls = PROVIDERS[name.lower()]
    return cls(config)


# Importing the built-in providers registers them.
from . import azure, facebook, github, google  # noqa: E402,F401
