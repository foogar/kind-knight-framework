"""Facebook Login provider."""

from __future__ import annotations

from typing import Any

from . import OAuthIdentity, OAuthProvider, register_provider


@register_provider
class FacebookProvider(OAuthProvider):
    name = "facebook"
    authorize_endpoint = "https://www.facebook.com/v19.0/dialog/oauth"
    token_endpoint = "https://graph.facebook.com/v19.0/oauth/access_token"
    userinfo_endpoint = (
        "https://graph.facebook.com/me?fields=id,name,email,picture.type(large)"
    )
    default_scopes = ("email", "public_profile")
    trust_email = False
    scope_separator = ","

    def _identity(self, data: dict[str, Any]) -> OAuthIdentity:
        subject = str(data.get("id", ""))
        if not subject:
            raise ValueError("Facebook userinfo response is missing 'id'")
        picture = data.get("picture") or {}
        avatar = (picture.get("data") or {}).get("url") if isinstance(picture, dict) else None
        return OAuthIdentity(
            provider=self.name,
            subject=subject,
            email=data.get("email"),
            # Facebook only returns an email for accounts that have one, but it
            # does not expose an explicit verification flag.  Treat it as
            # unverified for auto-linking unless the app opts in.
            email_verified=False,
            name=data.get("name"),
            avatar_url=avatar,
        )
