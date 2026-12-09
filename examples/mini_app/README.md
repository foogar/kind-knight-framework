# Mini app example

A complete, runnable Kind Knight app in one file: explicit `Router`,
signed-cookie demo session, CSRF-protected forms, a multipart upload,
static files, `/health`, and JSON endpoints.

```bash
cd examples/mini_app
export SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
uvicorn main:app --host 127.0.0.1 --port 8000
```

Then open <http://127.0.0.1:8000/>, use the demo sign-in, add a note, and
upload a small text file. The database (`app.db`) and settings come from
this directory (`Settings.from_env(app_dir=...)`) — set `DATABASE_PATH` to
relocate it.

Notes:

- The demo sign-in is a teaching shortcut. Real apps sign users in with
  OAuth (`install_oauth`) — see the framework README.
- Templates are plain strings here so the example runs with zero extra
  dependencies; swap in `TemplateEngine` from the `templating` extra for
  real templates.
- The framework's test suite exercises this app via `TestClient`
  (`tests/test_example_app.py`), which is a good pattern to copy.
