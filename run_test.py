"""Small end-to-end smoke test: ``python run_test.py``."""

from __future__ import annotations

import asyncio
from dataclasses import replace

from kind_knight_framework.app import make_app
from kind_knight_framework.config import settings
from kind_knight_framework.router import Router
from kind_knight_framework.web import Request, json_response

router = Router()


@router.route("GET", r"/hello")
async def hello(request: Request):
    return json_response({"msg": "hello"})


async def main() -> None:
    app = make_app(
        replace(settings, session_secret="dev-secret", dev_auth_enabled=True),
        router=router,
        initialize_db=False,
        validate_sessions=False,
    )
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await app(
        {
            "type": "http",
            "method": "GET",
            "path": "/hello",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 1234),
            "scheme": "http",
        },
        receive,
        send,
    )
    start = next(item for item in sent if item["type"] == "http.response.start")
    body = b"".join(
        item.get("body", b"")
        for item in sent
        if item["type"] == "http.response.body"
    )
    print(start["status"], body.decode())


if __name__ == "__main__":
    asyncio.run(main())
