"""Minimal end-to-end Kind Knight app: sessions, CSRF, forms, uploads.

Run from this directory:

    SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(48))") \\
        uvicorn main:app --host 127.0.0.1 --port 8000

The demo "login" below creates a session for a seeded demo user.  It is a
teaching shortcut — real apps use OAuth (see the framework README) instead
of inventing their own sign-in.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

from kind_knight_framework import (
    Request,
    Response,
    Router,
    Settings,
    html_response,
    json_response,
    make_app,
    redirect,
    require_csrf,
    start_session,
)

HERE = Path(__file__).resolve().parent
settings = Settings.from_env(app_dir=HERE)
router = Router()
notes: list[str] = []


def _csrf_field(request: Request) -> str:
    token = escape(str(request.session.get("csrf", "")), quote=True)
    return f'<input type="hidden" name="csrf" value="{token}">'


def _page(body: str) -> Response:
    return html_response(
        "<!doctype html><html><head><meta charset=utf-8>"
        '<link rel="stylesheet" href="/static/site.css">'
        "<title>Kind Knight mini app</title></head>"
        f"<body>{body}</body></html>"
    )


@router.route("GET", r"/")
async def home(request: Request) -> Response:
    uid = request.session.get("uid")
    if uid is None:
        body = (
            "<h1>Kind Knight mini app</h1>"
            '<p><a href="/demo-login">Demo sign-in</a></p>'
        )
    else:
        items = "".join(f"<li>{escape(note)}</li>" for note in notes)
        field = _csrf_field(request)
        body = (
            "<h1>Notes</h1>"
            f"<ul>{items}</ul>"
            '<form method="post" action="/notes">'
            f"{field}"
            '<label>New note <input name="title" required></label>'
            "<button>Add</button></form>"
            '<form method="post" action="/upload" enctype="multipart/form-data">'
            f"{field}"
            '<label>Upload text file <input type="file" name="attachment"></label>'
            "<button>Upload</button></form>"
            '<p><a href="/profile">Profile</a></p>'
        )
    return _page(body)


@router.route("GET", r"/demo-login")
async def demo_login(request: Request) -> Response:
    user = request.state["database"].user_by_email("demo@example.com")
    uid = int(user["id"]) if user else 0
    response = redirect("/")
    start_session(response, uid, request=request)
    return response


@router.route("GET", r"/profile")
async def profile(request: Request) -> Response:
    uid = request.session.get("uid")
    if uid is None:
        return json_response({"detail": "Not signed in"}, status=401)
    user = request.state["database"].get_user(int(uid))
    email = escape(str(user["email"]) if user else "?")
    return _page(f"<h1>Profile</h1><p>Signed in as {email}</p>")


@router.route("POST", r"/notes")
async def add_note(request: Request) -> Response:
    require_csrf(request)
    title = request.form().get("title", "").strip()
    if title:
        notes.append(title)
    return redirect("/")


@router.route("POST", r"/upload")
async def upload(request: Request) -> Response:
    require_csrf(request)
    _fields, files = request.multipart()
    attachment = files.get("attachment")
    if attachment is None:
        return json_response({"detail": "No file uploaded"}, status=400)
    return json_response(
        {
            "filename": attachment.filename,
            "content_type": attachment.content_type,
            "size": attachment.size,
        }
    )


@router.route("GET", r"/api/notes")
async def api_notes(request: Request) -> Response:
    return json_response({"notes": notes})


app = make_app(settings, router=router, static_dir=HERE / "static")
app.ensure_initialized()
if app.database.user_by_email("demo@example.com") is None:
    app.database.create_user("demo@example.com", "Demo User")
