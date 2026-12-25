"""OAuth identity resolution and route flow tests."""

from __future__ import annotations

import pytest

from kind_knight_framework import database
from kind_knight_framework.auth import oauth
from kind_knight_framework.auth.providers import OAuthIdentity, ProviderConfig
from kind_knight_framework.web import HTTPError, Request


def make_request(**kwargs) -> Request:
    return Request(
        method=kwargs.pop("method", "GET"),
        path=kwargs.pop("path", "/"),
        query=kwargs.pop("query", {}),
        headers=kwargs.pop("headers", {}),
        cookies=kwargs.pop("cookies", {}),
        body=kwargs.pop("body", b""),
        client_host="127.0.0.1",
        scheme="http",
        **kwargs,
    )


class FakeProvider:
    name = "fake"
    supports_pkce = True
    config = ProviderConfig(
        client_id="id",
        client_secret="secret",
        redirect_uri="https://example.test/auth/fake/callback",
        scopes=("email",),
        trust_email=True,
    )

    def __init__(self) -> None:
        self.identity = OAuthIdentity(
            "fake", "subject-1", "user@example.com", True, "Test User"
        )

    def authorize_url(self, state, code_challenge="", redirect_uri=""):
        return f"https://provider.test/authorize?state={state}"

    async def exchange_code(self, code, code_verifier="", redirect_uri=""):
        return {"access_token": "token"}

    async def fetch_identity(self, access_token):
        return self.identity


def test_verified_email_links_multiple_providers(test_settings):
    db = database.Database(test_settings)
    provider = FakeProvider()
    request = make_request(state={"settings": test_settings})
    first = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("fake", "subject-1", "user@example.com", True, "Test"),
    )
    second = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("other", "subject-2", "user@example.com", True, "Test"),
    )
    assert first == second
    accounts = db.list_oauth_accounts(first)
    assert {account["provider"] for account in accounts} == {"fake", "other"}


def test_known_identity_returns_same_user(test_settings):
    provider = FakeProvider()
    request = make_request(state={"settings": test_settings})
    first = oauth._resolve_user(request, provider, provider.identity)
    second = oauth._resolve_user(request, provider, provider.identity)
    assert first == second


def test_verified_email_does_not_auto_link_for_untrusted_provider(test_settings):
    db = database.Database(test_settings)
    provider = FakeProvider()
    provider.config = ProviderConfig(
        client_id="id",
        client_secret="secret",
        scopes=("email",),
        trust_email=False,
    )
    request = make_request(state={"settings": test_settings})
    first = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("fake", "subject-1", "user@example.com", True, "Test"),
    )
    second = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("other", "subject-2", "user@example.com", True, "Test"),
    )
    assert first != second
    assert db.get_user(second)["email"] is None


def test_unverified_email_does_not_auto_link(test_settings):
    db = database.Database(test_settings)
    provider = FakeProvider()
    request = make_request(state={"settings": test_settings})
    first = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("fake", "subject-1", "user@example.com", True, "Test"),
    )
    second = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("other", "subject-2", "user@example.com", False, "Test"),
    )
    assert first != second
    assert db.get_user(second)["email"] is None


def test_explicit_link_intent(test_settings):
    db = database.Database(test_settings)
    provider = FakeProvider()
    uid = db.create_user("user@example.com", "Test")
    request = make_request(
        cookies={oauth.INTENT_COOKIE: "link"},
        session={"uid": uid},
        state={"settings": test_settings},
    )
    linked = oauth._resolve_user(
        request,
        provider,
        OAuthIdentity("other", "subject-9", "other@example.com", True, "Other"),
    )
    assert linked == uid
    assert db.find_oauth_account("other", "subject-9")["user_id"] == uid


def test_link_conflict_returns_409(test_settings):
    db = database.Database(test_settings)
    provider = FakeProvider()
    first = oauth._resolve_user(provider=provider, request=make_request(state={"settings": test_settings}), identity=OAuthIdentity("fake", "subject-1", "a@example.com", True))
    second = db.create_user("b@example.com", "B")
    request = make_request(
        cookies={oauth.INTENT_COOKIE: "link"},
        session={"uid": second},
        state={"settings": test_settings},
    )
    with pytest.raises(HTTPError) as exc:
        oauth._resolve_user(request, provider, provider.identity)
    assert exc.value.status == 409
    assert first != second


def test_facebook_email_trust_is_opt_in():
    from kind_knight_framework.auth.providers.facebook import FacebookProvider

    untrusted = FacebookProvider(
        ProviderConfig(
            client_id="id",
            client_secret="secret",
            scopes=("email",),
            trust_email=False,
        )
    )
    trusted = FacebookProvider(
        ProviderConfig(
            client_id="id",
            client_secret="secret",
            scopes=("email",),
            trust_email=True,
        )
    )
    data = {"id": "facebook-1", "email": "user@example.com", "name": "User"}

    # Facebook exposes no verification flag, so neither provider may claim a
    # provider-asserted verified email.  Linking by that unverified email is
    # governed separately by allow_unverified_email_linking.
    assert untrusted._identity(data).email_verified is False
    assert trusted._identity(data).email_verified is False
    assert trusted._identity({"id": "facebook-1"}).email_verified is False


def test_facebook_unverified_linking_requires_explicit_policy(test_settings, caplog):
    db = database.Database(test_settings)
    from kind_knight_framework.auth.providers.facebook import FacebookProvider

    existing = db.create_user("victim@example.com", "Victim")
    identity = OAuthIdentity(
        "facebook", "fb-1", "victim@example.com", False, "Attacker"
    )

    def fake_provider(**overrides):
        config = ProviderConfig(
            client_id="id",
            client_secret="secret",
            scopes=("email",),
            trust_email=False,
            allow_unverified_email_linking=False,
        )
        for key, value in overrides.items():
            object.__setattr__(config, key, value)
        provider = FacebookProvider(config)
        provider.config = config
        return provider

    request = make_request(state={"settings": test_settings})
    # Policy off: a separate account, no silent attach to the victim.
    separate = oauth._resolve_user(request, fake_provider(), identity)
    assert separate != existing
    assert db.find_oauth_account("facebook", "fb-1")["user_id"] == separate

    existing2 = db.create_user("second@example.com", "Second")
    identity2 = OAuthIdentity(
        "facebook", "fb-2", "second@example.com", False, "User"
    )
    # Policy explicitly on: linking by unverified email is allowed, but the
    # stored row still records email_verified=0 (no synthesized assertion).
    linked = oauth._resolve_user(
        request,
        fake_provider(allow_unverified_email_linking=True),
        identity2,
    )
    assert linked == existing2
    row = db.find_oauth_account("facebook", "fb-2")
    assert row["user_id"] == existing2
    assert row["email_verified"] == 0


def test_facebook_legacy_trust_env_no_longer_enables_unverified_linking(monkeypatch, caplog):
    # The deprecated OAUTH_FACEBOOK_TRUST_EMAIL alias was removed in 0.6.0:
    # it must not enable unverified-email linking (explicit opt-in only).
    from kind_knight_framework.auth.providers.facebook import FacebookProvider

    monkeypatch.setenv("OAUTH_FACEBOOK_TRUST_EMAIL", "1")
    monkeypatch.delenv("OAUTH_FACEBOOK_ALLOW_UNVERIFIED_EMAIL_LINKING", raising=False)
    with caplog.at_level("WARNING"):
        config = FacebookProvider.config_from_env("https://example.test")
    assert config.allow_unverified_email_linking is False
    assert "unverified-email account linking is enabled" not in caplog.text


def test_facebook_uses_a_supported_graph_version():
    from kind_knight_framework.auth.providers.facebook import FacebookProvider

    default = FacebookProvider(
        ProviderConfig(client_id="id", client_secret="secret")
    )
    assert "/v27.0/" in default.authorize_endpoint
    assert "/v27.0/" in default.token_endpoint
    assert "/v27.0/me" in default.userinfo_endpoint

    custom = FacebookProvider(
        ProviderConfig(
            client_id="id", client_secret="secret", api_version="v25.0"
        )
    )
    assert "/v25.0/" in custom.authorize_endpoint
    assert "/v25.0/" in custom.token_endpoint
    assert "/v25.0/me" in custom.userinfo_endpoint


def test_facebook_api_version_from_env(monkeypatch):
    from kind_knight_framework.auth.providers.facebook import FacebookProvider

    monkeypatch.setenv("OAUTH_FACEBOOK_API_VERSION", "v26.0")
    config = FacebookProvider.config_from_env("https://example.test")
    assert config.api_version == "v26.0"


def test_safe_next_only_local_paths():
    for value in ("/join/abc", "/#/list/2", "/path?x=1"):
        assert oauth._safe_next(value) == value
    for value in (None, "", "https://evil.example", "//evil.example", "/\\evil", "/a\nb"):
        assert oauth._safe_next(value) == "/"


async def test_login_and_callback_honour_next(test_settings, monkeypatch):
    provider = FakeProvider()
    monkeypatch.setattr(oauth, "get_provider", lambda name: provider)

    login_request = make_request(
        path="/auth/fake/login",
        params={"provider": "fake"},
        query={"next": ["/join/token-1"]},
        state={"settings": test_settings},
    )
    login_response = await oauth.login(login_request)
    cookies: dict[str, str] = {}
    for raw in login_response.cookies:
        pair = raw.split(";", 1)[0]
        name, value = pair.split("=", 1)
        cookies[name] = value
    assert oauth.NEXT_COOKIE in cookies

    callback_request = make_request(
        path="/auth/fake/callback",
        params={"provider": "fake"},
        query={"code": ["code-1"], "state": [cookies[oauth.STATE_COOKIE]]},
        cookies=cookies,
        state={"settings": test_settings},
    )
    callback_response = await oauth.callback(callback_request)
    assert callback_response.headers["Location"] == "/join/token-1"
    assert any(
        cookie.startswith(f"{oauth.NEXT_COOKIE}=") and "Max-Age=0" in cookie
        for cookie in callback_response.cookies
    )


async def test_login_and_callback_flow(test_settings, monkeypatch):
    provider = FakeProvider()
    monkeypatch.setattr(oauth, "get_provider", lambda name: provider)

    login_request = make_request(
        path="/auth/fake/login",
        params={"provider": "fake"},
        state={"settings": test_settings},
    )
    login_response = await oauth.login(login_request)
    assert login_response.status == 303
    cookies: dict[str, str] = {}
    for raw in login_response.cookies:
        pair = raw.split(";", 1)[0]
        name, value = pair.split("=", 1)
        cookies[name] = value
    state = cookies[oauth.STATE_COOKIE]

    callback_request = make_request(
        path="/auth/fake/callback",
        params={"provider": "fake"},
        query={"code": ["code-1"], "state": [state]},
        cookies=cookies,
        state={"settings": test_settings},
    )
    callback_response = await oauth.callback(callback_request)
    assert callback_response.status == 303
    assert any(
        cookie.startswith(f"{test_settings.cookie_name}=")
        for cookie in callback_response.cookies
    )
