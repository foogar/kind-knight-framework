"""Configuration validation tests."""

from __future__ import annotations

from dataclasses import replace

import pytest


def test_short_or_placeholder_secret_is_rejected(test_settings):
    weak = replace(
        test_settings,
        dev_auth_enabled=False,
        session_secret="short",
    )
    with pytest.raises(RuntimeError, match="at least"):
        weak.validate()

    placeholder = replace(
        test_settings,
        dev_auth_enabled=False,
        session_secret="replace-me",
    )
    with pytest.raises(RuntimeError, match="placeholder"):
        placeholder.validate()


def test_empty_secret_allowed_only_in_dev(test_settings):
    dev = replace(test_settings, dev_auth_enabled=True, session_secret="")
    dev.validate()

    production = replace(test_settings, dev_auth_enabled=False, session_secret="")
    with pytest.raises(RuntimeError, match="SESSION_SECRET must be set"):
        production.validate()


def test_strong_secret_and_custom_cookie_name(test_settings):
    configured = replace(
        test_settings,
        dev_auth_enabled=False,
        session_secret="x" * 32,
        session_cookie_name="checklist_session",
    )
    configured.validate()
    assert configured.cookie_name == "checklist_session"


def test_host_cookie_name_requires_secure(test_settings):
    configured = replace(
        test_settings,
        session_cookie_name="__Host-checklist",
        session_cookie_secure=False,
    )
    with pytest.raises(RuntimeError, match="__Host-"):
        configured.validate()


def test_cookie_name_rejects_delimiters(test_settings):
    configured = replace(test_settings, session_cookie_name="bad name")
    with pytest.raises(RuntimeError, match="delimiters"):
        configured.validate()
