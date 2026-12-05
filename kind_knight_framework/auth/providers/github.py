"""GitHub OAuth provider."""

from __future__ import annotations

from typing import Any

from ..._lazy import lazy_import
from . import OAuthIdentity, OAuthProvider, register_provider


@register_provider
class GitHubProvider(OAuthProvider):
    name = "github"
    authorize_endpoint = "https://github.com/login/oauth/authorize"
    token_endpoint = "https://github.com/login/oauth/access_token"
    userinfo_endpoint = "https://api.github.com/user"
    default_scopes = ("read:user", "user:email")
    trust_email = False
    # GitHub OAuth Apps do not use PKCE; sending the parameters is unnecessary.
    supports_pkce = False

    async def fetch_identity(self, access_token: str) -> OAuthIdentity:
        httpx = lazy_import("httpx", feature="oauth")
        async with httpx.AsyncClient(timeout=15) as client:
            user = await self._get_json(client, self.userinfo_endpoint, access_token)
            email = user.get("email")
            verified = False
            try:
                emails = await self._get_json(
                    client, "https://api.github.com/user/emails", access_token
                )
                primary = next(
                    (
                        item
                        for item in emails
                        if item.get("primary") and item.get("verified")
                    ),
                    None,
                )
                if primary:
                    email = primary["email"]
                    verified = True
                else:
                    fallback = next(
                        (item for item in emails if item.get("verified")), None
                    )
                    if fallback:
                        email = fallback["email"]
                        verified = True
            except Exception:
                # The user may not have granted the user:email scope.
                pass

        subject = str(user.get("id", ""))
        if not subject:
            raise ValueError("GitHub user response is missing 'id'")
        return OAuthIdentity(
            provider=self.name,
            subject=subject,
            email=email,
            email_verified=verified,
            name=user.get("name") or user.get("login"),
            avatar_url=user.get("avatar_url"),
        )
