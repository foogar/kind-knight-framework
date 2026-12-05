"""Helpers for optional, lazily imported features."""

from __future__ import annotations

import importlib
import importlib.util
from types import ModuleType


class MissingOptionalDependency(RuntimeError):
    """Raised when an optional feature is used without its dependency."""


def has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def lazy_import(module: str, *, feature: str | None = None) -> ModuleType:
    """Import ``module`` or raise a helpful error naming the install extra."""

    try:
        return importlib.import_module(module)
    except ImportError as exc:
        extra = f" Install it with: pip install kind-knight-framework[{feature}]" if feature else ""
        raise MissingOptionalDependency(
            f"Optional dependency required by {module!r} is not installed.{extra}"
        ) from exc
