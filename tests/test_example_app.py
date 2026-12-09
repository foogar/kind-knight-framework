"""Exercise the bundled mini app through the shipped TestClient."""

from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path

import pytest

from kind_knight_framework.testing import TestClient

MINI = Path(__file__).resolve().parent.parent / "examples" / "mini_app" / "main.py"


@pytest.fixture(scope="module")
def mini_app(tmp_path_factory):
    db_path = tmp_path_factory.mktemp("mini") / "mini.db"
    old = {
        key: os.environ.get(key)
        for key in ("DATABASE_PATH", "SESSION_SECRET", "DEV_AUTH_ENABLED")
    }
    os.environ["DATABASE_PATH"] = str(db_path)
    os.environ["SESSION_SECRET"] = "test-secret-for-mini-app-0123456789abcd"
    os.environ.pop("DEV_AUTH_ENABLED", None)
    spec = importlib.util.spec_from_file_location("kind_knight_mini_app", MINI)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module.app
    for key, value in old.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


async def test_mini_app_end_to_end(mini_app):
    async with TestClient(mini_app) as client:
        res = await client.get("/")
        assert res.status == 200
        assert "Demo sign-in" in res.text

        res = await client.get("/health")
        assert res.status == 200
        assert res.json() == {"status": "ok"}

        res = await client.get("/static/hello.txt")
        assert res.status == 200
        assert res.text == "hello from static files\n"
        assert res.headers["accept-ranges"] == "bytes"

        ranged = await client.get(
            "/static/hello.txt", headers={"range": "bytes=0-4"}
        )
        assert ranged.status == 206
        assert ranged.body == b"hello"
        assert ranged.headers["content-range"] == "bytes 0-4/24"

        res = await client.get("/demo-login")
        assert res.status == 303

        res = await client.get("/profile")
        assert res.status == 200
        assert "demo@example.com" in res.text

        # Notes require a valid CSRF token.
        res = await client.post("/notes", data={"title": "nope"})
        assert res.status == 403

        res = await client.get("/")
        match = re.search(r'name="csrf" value="([^"]+)"', res.text)
        assert match, res.text
        csrf = match.group(1)

        res = await client.post("/notes", data={"title": "Buy milk", "csrf": csrf})
        assert res.status == 303

        res = await client.get("/api/notes")
        assert res.json() == {"notes": ["Buy milk"]}

        boundary = "----kindknighttestboundary"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="csrf"\r\n\r\n'
            f"{csrf}\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="attachment"; filename="note.txt"\r\n'
            "Content-Type: text/plain\r\n\r\n"
            "hello upload\r\n"
            f"--{boundary}--\r\n"
        ).encode()
        res = await client.post(
            "/upload",
            content=body,
            headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        )
        assert res.status == 200, res.text
        assert res.json() == {
            "filename": "note.txt",
            "content_type": "text/plain",
            "size": len("hello upload"),
        }
