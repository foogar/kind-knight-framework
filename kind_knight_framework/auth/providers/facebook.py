"""Facebook Login provider."""

from __future__ import annotations

from typing import Any

from . import OAuthIdentity, OAuthProvider, register_provider


@register_provider
class FacebookProvider(OAuthProvider):
    name = "facebook"
    # Graph API versions expire roughly two years after release. v19.0 was
    # removed on 21 May 2026, so always build the endpoints from a version that
    # Meta still supports. Override with OAUTH_FACEBOOK_API_VERSION when a
    # newer version is needed; the default is the latest release as of v3.
    default_api_version = "v27.0"
    default_scopes = ("email", "public_profile")
    trust_email = False
    scope_separator = ","

    def __init__(self, config: ProviderConfig) -> None:
        super().__init__(config)
        version = config.api_version or self.default_api_version
        self.authorize_endpoint = (
            f"https://www.facebook.com/{version}/dialog/oauth"
        )
        self.token_endpoint = (
            f"https://graph.facebook.com/{version}/oauth/access_token"
        )
        self.userinfo_endpoint = (
            f"https://graph.facebook.com/{version}/me"
            "?fields=id,name,email,picture.type(large)"
        )

    def _identity(self, data: dict[str, Any]) -> OAuthIdentity:
        subject = str(data.get("id", ""))
        if not subject:
            raise ValueError("Facebook userinfo response is missing 'id'")
        picture = data.get("picture") or {}
        avatar = (picture.get("data") or {}).get("url") if isinstance(picture, dict) else None
        email = data.get("email")
        return OAuthIdentity(
            provider=self.name,
            subject=subject,
            email=email,
            # Facebook does not expose a verification flag, so its email is
            # never *provider-verified*.  Apps may still opt into linking by
            # that unverified email via allow_unverified_email_linking (the
            # legacy OAUTH_FACEBOOK_TRUST_EMAIL switch maps onto it); that is
            # an explicit app policy decision, not a provider assertion, and
            # is never persisted as email_verified=1.
            email_verified=False,
            name=data.get("name"),
            avatar_url=avatar,
        )
