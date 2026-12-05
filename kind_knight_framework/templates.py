"""Jinja2 templating helper (optional)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from ._lazy import lazy_import
from .config import settings
from .web import Request, Response, html_response


class TemplateEngine:
    def __init__(
        self,
        directory: str | Path | None = None,
        *,
        autoescape: bool = True,
        globals: Mapping[str, Any] | None = None,
    ) -> None:
        jinja2 = lazy_import("jinja2", feature="templating")
        self.directory = Path(directory or settings.templates_dir)
        self.env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(self.directory)),
            autoescape=autoescape,
        )
        if globals:
            self.env.globals.update(globals)

        try:
            from markupsafe import Markup, escape
        except ImportError:  # pragma: no cover - Jinja2 ships markupsafe
            Markup = str  # type: ignore[assignment]
            escape = lambda value: value  # type: ignore[assignment]

        @jinja2.pass_context
        def csrf_field(context: Any) -> Any:
            request = context.get("request")
            token = request.session.get("csrf", "") if request is not None else ""
            return Markup(
                f'<input type="hidden" name="csrf" value="{escape(token)}">'
            )

        self.env.globals["csrf_field"] = csrf_field

    def render(
        self,
        name: str,
        context: Mapping[str, Any] | None = None,
        *,
        request: Request | None = None,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> Response:
        values = dict(context or {})
        if request is not None:
            values.setdefault("request", request)
            values.setdefault("csrf_token", request.session.get("csrf", ""))
            values.setdefault("csp_nonce", request.state.get("csp_nonce", ""))
        html = self.env.get_template(name).render(**values)
        response = html_response(html, status=status)
        if headers:
            response.headers.update(headers)
        return response

    def render_string(
        self,
        source: str,
        context: Mapping[str, Any] | None = None,
        *,
        request: Request | None = None,
    ) -> str:
        values = dict(context or {})
        if request is not None:
            values.setdefault("request", request)
            values.setdefault("csrf_token", request.session.get("csrf", ""))
            values.setdefault("csp_nonce", request.state.get("csp_nonce", ""))
        return self.env.from_string(source).render(**values)


def from_env(**kwargs: Any) -> TemplateEngine:
    return TemplateEngine(settings.templates_dir, **kwargs)


def install(app: Any, directory: str | Path | None = None, **kwargs: Any) -> TemplateEngine:
    engine = TemplateEngine(directory, **kwargs)
    app.templates = engine
    return engine
