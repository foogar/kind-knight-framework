"""Consistent request logging hooks."""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

from .web import Request, Response

LOGGER_NAME = "kind_knight_framework"


def configure(level: str | int = "INFO", *, json_format: bool = False) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        if json_format:
            handler.setFormatter(_JsonFormatter())
        else:
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
            )
        logger.addHandler(handler)
    return logger


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "extra_fields", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload, separators=(",", ":"))


class RequestLogger:
    def __init__(
        self,
        logger: logging.Logger | None = None,
        *,
        level: int = logging.INFO,
        json_format: bool = False,
    ) -> None:
        self.logger = logger or configure(level=level, json_format=json_format)
        self.level = level

    def log(self, request: Request, response: Response, duration_ms: float) -> None:
        request_id = request.state.get("request_id") or request.header("x-request-id")
        if not request_id:
            request_id = uuid.uuid4().hex
            request.state["request_id"] = request_id
        response.set_header_default("X-Request-ID", request_id)
        self.logger.log(
            self.level,
            "%s %s -> %s %.1fms",
            request.method,
            request.path,
            response.status,
            duration_ms,
            extra={
                "extra_fields": {
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.path,
                    "status": response.status,
                    "duration_ms": round(duration_ms, 1),
                    "client": request.client_host,
                }
            },
        )


def install(app: Any, **kwargs: Any) -> RequestLogger:
    logger = RequestLogger(**kwargs)
    app.request_logger = logger
    return logger
