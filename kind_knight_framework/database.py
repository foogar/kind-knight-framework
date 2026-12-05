"""SQLite access, schema migrations, and OAuth account storage."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Any, Callable, Iterator, Mapping

from .config import settings

DB_FILE = str(settings.database_path)
SCHEMA_VERSION = 5


class OAuthAccountConflict(Exception):
    """Raised when a provider identity is already linked to another user."""


def configure(config) -> None:
    """Point the database helpers at a specific settings object.

    A process normally uses one database; this exists so ``make_app(settings=...)``
    (and tests) can select a different path without re-importing the module.
    """

    global settings, DB_FILE
    settings = config
    DB_FILE = str(config.database_path)


def _db_path() -> str:
    return str(settings.database_path)


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path(), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[None]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT COLLATE NOCASE UNIQUE,
    name TEXT,
    session_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)
"""

OAUTH_ACCOUNTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT COLLATE NOCASE,
    email_verified INTEGER NOT NULL DEFAULT 0,
    display_name TEXT,
    avatar_url TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TEXT,
    UNIQUE(provider, subject),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
)
"""

SESSIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    user_agent TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
)
"""

BASE_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS lists (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        is_resettable BOOLEAN DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS list_shares (
        list_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        PRIMARY KEY(list_id, user_id),
        FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS list_invites (
        list_id INTEGER NOT NULL,
        email TEXT COLLATE NOCASE NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(list_id, email),
        FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        list_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        status TEXT CHECK(status IN ('pending', 'completed')) DEFAULT 'pending',
        position INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE
    )
    """,
]

INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_oauth_user ON oauth_accounts(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_oauth_email ON oauth_accounts(email)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
]


def _table_info(conn: sqlite3.Connection, table: str) -> dict[str, sqlite3.Row]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {row["name"]: row for row in rows}


def _needs_user_rebuild(info: dict[str, sqlite3.Row]) -> bool:
    if not info:
        return False
    email_info = info.get("email")
    return (
        "session_epoch" not in info
        or "google_sub" in info
        or (email_info is not None and int(email_info["notnull"] or 0) == 1)
    )


def _rebuild_users(conn: sqlite3.Connection, old_info: dict[str, sqlite3.Row]) -> None:
    """Rebuild ``users`` to the current schema while preserving rows.

    SQLite cannot drop columns or change NOT NULL in place on older versions,
    so the table is recreated.  Child tables reference ``users`` by name; with
    foreign keys disabled during the swap the references resolve again after
    the rename.
    """

    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        with transaction(conn):
            duplicates = conn.execute(
                """
                SELECT lower(email) AS email, COUNT(*) AS count
                FROM users
                WHERE email IS NOT NULL
                GROUP BY lower(email)
                HAVING COUNT(*) > 1
                """
            ).fetchall()
            if duplicates:
                emails = ", ".join(row["email"] for row in duplicates)
                raise RuntimeError(
                    "Cannot migrate users: case-insensitive duplicate emails "
                    f"must be resolved first ({emails})"
                )
            if "google_sub" in old_info:
                duplicate_subs = conn.execute(
                    """
                    SELECT google_sub, COUNT(*) AS count
                    FROM users
                    WHERE google_sub IS NOT NULL AND google_sub != ''
                    GROUP BY google_sub
                    HAVING COUNT(*) > 1
                    """
                ).fetchall()
                if duplicate_subs:
                    raise RuntimeError(
                        "Cannot migrate users: duplicate google_sub values must "
                        "be resolved first"
                    )
            conn.execute("DROP TABLE IF EXISTS users_new")
            conn.execute(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT COLLATE NOCASE UNIQUE,
                    name TEXT,
                    session_epoch INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                INSERT INTO users_new (id, email, name, session_epoch, created_at)
                SELECT id, email, name, 0, created_at FROM users
                """
            )
            if "google_sub" in old_info:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO oauth_accounts
                        (user_id, provider, subject, email, email_verified)
                    SELECT id, 'google', google_sub, email, 1
                    FROM users
                    WHERE google_sub IS NOT NULL AND google_sub != ''
                    """
                )
            conn.execute("DROP TABLE users")
            conn.execute("ALTER TABLE users_new RENAME TO users")
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def init_db(
    extra_migrations: Mapping[int, Callable[[sqlite3.Connection], None]] | None = None,
) -> int:
    """Create or migrate the schema.  Returns the resulting schema version.

    The framework owns versions up to ``SCHEMA_VERSION``. Applications can add
    migrations above that number; each runs once in its own transaction and the
    resulting version is stored in the same ``PRAGMA user_version`` counter.
    """

    extras = dict(extra_migrations or {})
    for target in extras:
        if (
            not isinstance(target, int)
            or isinstance(target, bool)
            or target <= SCHEMA_VERSION
        ):
            raise ValueError(
                "extra_migrations keys must be integers above "
                f"SCHEMA_VERSION ({SCHEMA_VERSION})"
            )

    with connection() as conn:
        current = int(conn.execute("PRAGMA user_version").fetchone()[0])
        old_info = _table_info(conn, "users")
        if not old_info:
            conn.execute(USERS_SCHEMA)
        conn.execute(OAUTH_ACCOUNTS_SCHEMA)
        if _needs_user_rebuild(old_info):
            _rebuild_users(conn, old_info)
        else:
            conn.execute(USERS_SCHEMA)
        for statement in BASE_SCHEMA:
            conn.execute(statement)
        conn.execute(SESSIONS_SCHEMA)
        for statement in INDEXES:
            conn.execute(statement)

        # Never move the version backwards: an app migration above the
        # framework's version must survive a restart.
        if current < SCHEMA_VERSION:
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        version = int(conn.execute("PRAGMA user_version").fetchone()[0])

        for target in sorted(extras):
            if target <= version:
                continue
            conn.execute("BEGIN IMMEDIATE")
            try:
                extras[target](conn)
                # PRAGMA cannot be parameterised; target is a validated int.
                conn.execute(f"PRAGMA user_version={int(target)}")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            version = target

        return version


# User helpers


def _norm_email(email: str | None) -> str | None:
    return email.strip().lower() if email and email.strip() else None


def get_user(user_id: int) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def user_by_email(email: str) -> dict[str, Any] | None:
    normalized = _norm_email(email)
    if not normalized:
        return None
    with connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?", (normalized,)
        ).fetchone()
        return dict(row) if row else None


def user_by_verified_email(email: str) -> dict[str, Any] | None:
    """Find a user by canonical email or any verified provider email."""

    normalized = _norm_email(email)
    if not normalized:
        return None
    with connection() as conn:
        row = conn.execute(
            """
            SELECT u.* FROM users u
            WHERE u.email = ?
            UNION
            SELECT u.* FROM users u
            JOIN oauth_accounts a ON a.user_id = u.id
            WHERE a.email = ? AND a.email_verified = 1
            LIMIT 1
            """,
            (normalized, normalized),
        ).fetchone()
        return dict(row) if row else None


def create_user(email: str | None = None, name: str | None = None) -> int:
    normalized = _norm_email(email)
    with connection() as conn:
        try:
            cursor = conn.execute(
                "INSERT INTO users (email, name) VALUES (?, ?)", (normalized, name)
            )
            return int(cursor.lastrowid)
        except sqlite3.IntegrityError:
            if normalized:
                row = conn.execute(
                    "SELECT id FROM users WHERE email = ?", (normalized,)
                ).fetchone()
                if row:
                    return int(row["id"])
            raise


def session_epoch(user_id: int) -> int | None:
    with connection() as conn:
        row = conn.execute(
            "SELECT session_epoch FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return int(row["session_epoch"]) if row else None


def bump_session_epoch(user_id: int) -> int:
    with connection() as conn:
        conn.execute(
            "UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ?",
            (user_id,),
        )
        row = conn.execute(
            "SELECT session_epoch FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return int(row["session_epoch"]) if row else 0


# OAuth account helpers


def find_oauth_account(provider: str, subject: str) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute(
            "SELECT * FROM oauth_accounts WHERE provider = ? AND subject = ?",
            (provider, subject),
        ).fetchone()
        return dict(row) if row else None


def link_account(user_id: int, identity: Any) -> int:
    """Attach a provider identity to an app user.

    ``identity`` may be an object with ``provider``, ``subject``, ``email``,
    ``email_verified``, ``name``/``display_name`` and ``avatar_url`` attributes,
    or a mapping with those keys.
    """

    def value(name: str, default: Any = None) -> Any:
        if isinstance(identity, dict):
            return identity.get(name, default)
        return getattr(identity, name, default)

    provider = value("provider")
    subject = value("subject")
    email = _norm_email(value("email"))
    verified = 1 if value("email_verified", False) else 0
    display_name = value("display_name", None) or value("name", None)
    avatar_url = value("avatar_url", None)

    with connection() as conn:
        existing = conn.execute(
            "SELECT * FROM oauth_accounts WHERE provider = ? AND subject = ?",
            (provider, subject),
        ).fetchone()
        if existing:
            if int(existing["user_id"]) != int(user_id):
                raise OAuthAccountConflict(
                    f"{provider} identity is already linked to another account"
                )
            conn.execute(
                """
                UPDATE oauth_accounts
                SET email = ?, email_verified = ?, display_name = ?,
                    avatar_url = ?, last_login_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (email, verified, display_name, avatar_url, existing["id"]),
            )
            if email and verified:
                conn.execute(
                    """
                    UPDATE users SET email = ?
                    WHERE id = ? AND email IS NULL
                      AND NOT EXISTS (
                          SELECT 1 FROM users WHERE email = ? AND id != ?
                      )
                    """,
                    (email, user_id, email, user_id),
                )
            return int(existing["id"])

        try:
            cursor = conn.execute(
                """
                INSERT INTO oauth_accounts
                    (user_id, provider, subject, email, email_verified,
                     display_name, avatar_url, last_login_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """,
                (user_id, provider, subject, email, verified, display_name, avatar_url),
            )
        except sqlite3.IntegrityError:
            # Another request linked the same identity concurrently.
            existing = conn.execute(
                "SELECT * FROM oauth_accounts WHERE provider = ? AND subject = ?",
                (provider, subject),
            ).fetchone()
            if existing and int(existing["user_id"]) == int(user_id):
                return int(existing["id"])
            raise OAuthAccountConflict(
                f"{provider} identity is already linked to another account"
            ) from None
        # The first verified email becomes the account's canonical contact
        # email.  Unverified provider emails are stored on the oauth_accounts
        # row but are never used for auto-linking or as the canonical address.
        if email and verified:
            conn.execute(
                """
                UPDATE users SET email = ?
                WHERE id = ? AND email IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM users WHERE email = ? AND id != ?
                  )
                """,
                (email, user_id, email, user_id),
            )
        return int(cursor.lastrowid)


def touch_oauth_login(account_id: int) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE oauth_accounts SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?",
            (account_id,),
        )


def unlink_account(user_id: int, provider: str) -> bool:
    with connection() as conn:
        cursor = conn.execute(
            "DELETE FROM oauth_accounts WHERE user_id = ? AND provider = ?",
            (user_id, provider),
        )
        return cursor.rowcount > 0


def list_oauth_accounts(user_id: int) -> list[dict[str, Any]]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM oauth_accounts WHERE user_id = ? ORDER BY provider",
            (user_id,),
        ).fetchall()
        return [dict(row) for row in rows]


def verified_emails(user_id: int) -> list[str]:
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT email FROM oauth_accounts
            WHERE user_id = ? AND email IS NOT NULL AND email_verified = 1
            """,
            (user_id,),
        ).fetchall()
        user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
    emails = {row["email"].lower() for row in rows if row["email"]}
    if user and user["email"]:
        emails.add(user["email"].lower())
    return sorted(emails)


def pending_invites(user_id: int) -> list[dict[str, Any]]:
    """Invites matching any verified email attached to the user."""

    emails = verified_emails(user_id)
    if not emails:
        return []
    placeholders = ",".join("?" for _ in emails)
    with connection() as conn:
        rows = conn.execute(
            f"""
            SELECT li.list_id, li.email, li.created_at, l.title
            FROM list_invites li
            JOIN lists l ON l.id = li.list_id
            WHERE lower(li.email) IN ({placeholders})
            ORDER BY li.created_at DESC
            """,
            tuple(emails),
        ).fetchall()
        return [dict(row) for row in rows]
