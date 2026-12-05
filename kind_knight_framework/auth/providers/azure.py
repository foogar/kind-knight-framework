"""Microsoft Entra ID (Azure AD) provider."""

from __future__ import annotations

from typing import Any

from . import OAuthIdentity, OAuthProvider, ProviderConfig, register_provider


@register_provider
class AzureProvider(OAuthProvider):
    name = "azure"
    default_scopes = ("openid", "email", "profile", "User.Read")
    trust_email = True
    include_scope_in_token = True

    def __init__(self, config: ProviderConfig) -> None:
        super().__init__(config)
        tenant = config.tenant or "common"
        self.authorize_endpoint = (
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"
        )
        self.token_endpoint = (
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        )
        self.userinfo_endpoint = (
            "https://graph.microsoft.com/v1.0/me"
            "?$select=id,displayName,mail,userPrincipalName"
        )
        self.jwks_uri = (
            f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"
        )

    def _identity(self, data: dict[str, Any]) -> OAuthIdentity:
        subject = str(data.get("id", ""))
        if not subject:
            raise ValueError("Microsoft Graph response is missing 'id'")
        email = data.get("mail") or data.get("userPrincipalName")
        return OAuthIdentity(
            provider=self.name,
            subject=subject,
            email=email,
            email_verified=bool(email),
            name=data.get("displayName"),
        )
