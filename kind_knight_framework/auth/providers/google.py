"""Google OAuth 2.0 / OpenID Connect provider."""

from __future__ import annotations

from typing import Any

from . import OAuthIdentity, OAuthProvider, register_provider


@register_provider
class GoogleProvider(OAuthProvider):
    name = "google"
    authorize_endpoint = "https://accounts.google.com/o/oauth2/v2/auth"
    token_endpoint = "https://oauth2.googleapis.com/token"
    userinfo_endpoint = "https://openidconnect.googleapis.com/v1/userinfo"
    default_scopes = ("openid", "email", "profile")
    trust_email = True
    issuer = "https://accounts.google.com"
    jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"

    def _identity(self, data: dict[str, Any]) -> OAuthIdentity:
        subject = str(data.get("sub", ""))
        if not subject:
            raise ValueError("Google userinfo response is missing 'sub'")
        return OAuthIdentity(
            provider=self.name,
            subject=subject,
            email=data.get("email"),
            email_verified=bool(data.get("email_verified")),
            name=data.get("name"),
            avatar_url=data.get("picture"),
        )
