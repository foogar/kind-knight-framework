"""Session, CSRF, and server-side session store tests."""

from __future__ import annotations

import time
from dataclasses import replace

import pytest

from kind_knight_framework import auth, database, sessions
from kind_knight_framework.web import HTTPError, Request, Response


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


def cookie_pair(response: Response) -> tuple[str, str]:
    raw = response.cookies[0]
    pair = raw.split(";", 1)[0]
    name, value = pair.split("=", 1)
    return name, value


def test_session_round_trip(test_settings):
    db = database.Database(test_settings)
    uid = db.create_user("user@example.com", "User")
    response = Response()
    auth.start_session(response, uid, config=test_settings)
    name, value = cookie_pair(response)
    request = make_request(cookies={name: value}, state={"settings": test_settings})
    auth.load_session(request)
    assert request.session["uid"] == uid
    assert request.session["csrf"]


def test_expired_session_is_ignored(test_settings):
    db = database.Database(test_settings)
    uid = db.create_user("user@example.com", "User")
    now = int(time.time())
    token = auth.sign_json(
        {"uid": uid, "csrf": "x", "iat": now - 10, "exp": now - 1, "epoch": 0},
        config=test_settings,
    )
    request = make_request(
        cookies={test_settings.cookie_name: token},
        state={"settings": test_settings},
    )
    auth.load_session(request)
    assert request.session == {}


def test_epoch_bump_invalidates_session(test_settings):
    db = database.Database(test_settings)
    uid = db.create_user("user@example.com", "User")
    response = Response()
    auth.start_session(response, uid, config=test_settings)
    name, value = cookie_pair(response)
    db.bump_session_epoch(uid)
    request = make_request(cookies={name: value}, state={"settings": test_settings})
    auth.load_session(request)
    assert request.session == {}


def test_csrf_header_and_form(test_settings):
    request = make_request(
        method="POST",
        headers={"x-csrf-token": "abc"},
        session={"csrf": "abc"},
    )
    auth.require_csrf(request)

    request = make_request(
        method="POST",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=b"csrf=abc&name=test",
        session={"csrf": "abc"},
    )
    auth.require_csrf(request)

    with pytest.raises(HTTPError):
        auth.require_csrf(
            make_request(
                method="POST",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body=b"csrf=wrong",
                session={"csrf": "abc"},
            )
        )


def test_csrf_origin_checks(test_settings):
    same_origin = make_request(
        method="POST",
        headers={
            "host": "app.example",
            "origin": "https://app.example",
            "x-csrf-token": "abc",
        },
        session={"csrf": "abc"},
    )
    auth.require_csrf(same_origin)

    cross_origin = make_request(
        method="POST",
        headers={
            "host": "app.example",
            "origin": "https://evil.example",
            "x-csrf-token": "abc",
        },
        session={"csrf": "abc"},
    )
    with pytest.raises(HTTPError):
        auth.require_csrf(cross_origin)

    cross_site = make_request(
        method="POST",
        headers={
            "host": "app.example",
            "sec-fetch-site": "cross-site",
            "x-csrf-token": "abc",
        },
        session={"csrf": "abc"},
    )
    with pytest.raises(HTTPError):
        auth.require_csrf(cross_site)

    allowed = make_request(
        method="POST",
        headers={
            "host": "app.example",
            "origin": "https://other.example",
            "x-csrf-token": "abc",
        },
        session={"csrf": "abc"},
    )
    auth.require_csrf(allowed, allowed_origins=("https://other.example",))

    auth.require_csrf(cross_origin, verify_origin=False)


def test_custom_cookie_name_is_used(test_settings):
    configured = replace(test_settings, session_cookie_name="checklist_session")
    response = Response()
    auth.start_session(response, 1, config=configured)
    assert response.cookies[0].startswith("checklist_session=")


def test_end_session(test_settings):
    response = Response()
    auth.end_session(response, config=test_settings)
    assert response.cookies[0].startswith(f"{test_settings.cookie_name}=")


def test_auth_delegates_to_installed_session_store(test_settings):
    db = database.Database(test_settings)
    uid = db.create_user("store@example.com", "Store")

    class FakeApp:
        settings = test_settings

    sessions.install(FakeApp())
    response = Response()
    auth.start_session(response, uid)
    name, value = cookie_pair(response)
    request = make_request(cookies={name: value}, state={"settings": test_settings})
    auth.load_session(request)
    assert request.session["uid"] == uid
    assert request.session["csrf"]

    auth.end_session(response, request)
    assert sessions.get_store().load(request) is None


def test_pending_invites_match_verified_emails(test_settings):
    db = database.Database(test_settings)
    from kind_knight_framework.auth.providers import OAuthIdentity

    uid = db.create_user("primary@example.com", "User")
    db.link_account(
        uid,
        OAuthIdentity("google", "subject-1", "alias@example.com", True, "User"),
    )
    with db.connection() as conn:
        cursor = conn.execute(
            "INSERT INTO lists (user_id, title) VALUES (?, ?)", (uid, "Shared list")
        )
        list_id = int(cursor.lastrowid)
        conn.execute(
            "INSERT INTO list_invites (list_id, email) VALUES (?, ?)",
            (list_id, "alias@example.com"),
        )
    invites = db.pending_invites(uid)
    assert len(invites) == 1
    assert invites[0]["title"] == "Shared list"


def test_server_side_session_store(test_settings):
    db = database.Database(test_settings)
    uid = db.create_user("user@example.com", "User")
    store = sessions.SessionStore(database=db)
    response = Response()
    payload = store.create(response, uid, ttl=3600, user_agent="pytest")
    name, value = cookie_pair(response)
    request = make_request(cookies={name: value}, state={"settings": test_settings})
    loaded = store.load(request)
    assert loaded is not None
    assert loaded["uid"] == uid
    assert loaded["csrf"] == payload["csrf"]

    store.destroy(request, response)
    assert store.load(request) is None
