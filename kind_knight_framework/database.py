"""SQLite access, schema migrations, and OAuth account storage."""

from __future__ import annotations

import sqlite3
import warnings
from contextlib import contextmanager
from typing import Any, Callable, Iterator, Mapping

from .config import settings

DB_FILE = str(settings.database_path)
SCHEMA_VERSION = 5


class OAuthAccountConflict(Exception):
    """Raised when a provider identity is already linked to another user."""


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


def _norm_email(email: str | None) -> str | None:
    return email.strip().lower() if email and email.strip() else None


class Database:
    """Per-app database handle.

    Each ``App`` owns one ``Database`` bound to its own ``Settings`` so two
    apps in one process never share a database file by accident.  The
    module-level helper functions at the end of this module are deprecated
    (since 0.6.0a1, removal planned for 0.6.0b1); use an explicit instance.
    """

    def __init__(self, config=None) -> None:
        self.settings = config if config is not None else globals()["settings"]

    @property
    def db_path(self) -> str:
        return str(self.settings.database_path)

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    def _table_info(self, conn: sqlite3.Connection, table: str) -> dict[str, sqlite3.Row]:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"]: row for row in rows}


    def _needs_user_rebuild(self, info: dict[str, sqlite3.Row]) -> bool:
        if not info:
            return False
        email_info = info.get("email")
        return (
            "session_epoch" not in info
            or "google_sub" in info
            or (email_info is not None and int(email_info["notnull"] or 0) == 1)
        )


    def _rebuild_users(self, conn: sqlite3.Connection, old_info: dict[str, sqlite3.Row]) -> None:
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


    def init_db(self,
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

        with self.connection() as conn:
            current = int(conn.execute("PRAGMA user_version").fetchone()[0])
            old_info = self._table_info(conn, "users")
            if not old_info:
                conn.execute(USERS_SCHEMA)
            conn.execute(OAUTH_ACCOUNTS_SCHEMA)
            if self._needs_user_rebuild(old_info):
                self._rebuild_users(conn, old_info)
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


    def get_user(self, user_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None


    def user_by_email(self, email: str) -> dict[str, Any] | None:
        normalized = _norm_email(email)
        if not normalized:
            return None
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ?", (normalized,)
            ).fetchone()
            return dict(row) if row else None


    def user_by_verified_email(self, email: str) -> dict[str, Any] | None:
        """Find a user by canonical email or any verified provider email."""

        normalized = _norm_email(email)
        if not normalized:
            return None
        with self.connection() as conn:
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


    def create_user(self, email: str | None = None, name: str | None = None) -> int:
        normalized = _norm_email(email)
        with self.connection() as conn:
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


    def session_epoch(self, user_id: int) -> int | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT session_epoch FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return int(row["session_epoch"]) if row else None


    def bump_session_epoch(self, user_id: int) -> int:
        with self.connection() as conn:
            conn.execute(
                "UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ?",
                (user_id,),
            )
            row = conn.execute(
                "SELECT session_epoch FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            value = int(row["session_epoch"]) if row else 0
        try:
            from .auth import _invalidate_epoch_cache

            _invalidate_epoch_cache(self.db_path, int(user_id))
        except Exception:
            pass
        return value


    # OAuth account helpers


    def find_oauth_account(self, provider: str, subject: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_accounts WHERE provider = ? AND subject = ?",
                (provider, subject),
            ).fetchone()
            return dict(row) if row else None


    def link_account(self, user_id: int, identity: Any) -> int:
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

        with self.connection() as conn:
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


    def touch_oauth_login(self, account_id: int) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE oauth_accounts SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?",
                (account_id,),
            )


    def unlink_account(self, user_id: int, provider: str) -> bool:
        with self.connection() as conn:
            cursor = conn.execute(
                "DELETE FROM oauth_accounts WHERE user_id = ? AND provider = ?",
                (user_id, provider),
            )
            return cursor.rowcount > 0


    def list_oauth_accounts(self, user_id: int) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM oauth_accounts WHERE user_id = ? ORDER BY provider",
                (user_id,),
            ).fetchall()
            return [dict(row) for row in rows]


    def verified_emails(self, user_id: int) -> list[str]:
        with self.connection() as conn:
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


    def pending_invites(self, user_id: int) -> list[dict[str, Any]]:
        """Invites matching any verified email attached to the user."""

        emails = self.verified_emails(user_id)
        if not emails:
            return []
        placeholders = ",".join("?" for _ in emails)
        with self.connection() as conn:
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


# --- Default database (deprecated since 0.6.0a1, removal planned 0.6.0b1) --
# The module-level helpers below delegate to a process-wide default
# ``Database`` for single-app backwards compatibility.  They are deprecated:
# framework internals use the per-app ``Database`` (``app.database`` /
# ``request.state["database"]``), and new code should do the same.

_default_database: Database | None = None


def _warn_legacy(name: str) -> None:
    warnings.warn(
        f"{name} is deprecated since 0.6.0a1 and will be removed in 0.6.0b1; "
        "use an explicit Database instance (app.database or "
        "request.state['database']) instead",
        DeprecationWarning,
        stacklevel=3,
    )


def _get_default_database() -> Database:
    global _default_database
    if _default_database is None:
        _default_database = Database(globals()["settings"])
    return _default_database


def default_database() -> Database:
    _warn_legacy("database.default_database")
    return _get_default_database()


def configure(config) -> None:
    """Point the legacy module-level helpers at ``config``'s database.

    Deprecated since 0.6.0a1 (removal planned for 0.6.0b1): construct a
    ``Database`` explicitly or pass settings to ``make_app``.  Retained so
    single-app code calling the module-level helpers keeps working for one
    pre-release cycle.
    """

    _warn_legacy("database.configure")
    global settings, DB_FILE, _default_database
    settings = config
    DB_FILE = str(config.database_path)
    _default_database = Database(config)


def connect() -> sqlite3.Connection:
    _warn_legacy("database.connect")
    return _get_default_database().connect()


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    _warn_legacy("database.connection")
    with _get_default_database().connection() as conn:
        yield conn


def _db_path() -> str:
    return _get_default_database().db_path


def init_db(extra_migrations=None) -> int:
    _warn_legacy("database.init_db")
    return _get_default_database().init_db(extra_migrations=extra_migrations)


def _delegate(name, *args, **kwargs):
    _warn_legacy(f"database.{name}")
    return getattr(_get_default_database(), name)(*args, **kwargs)


def get_user(user_id: int) -> dict[str, Any] | None:
    _warn_legacy("database.get_user")
    return _get_default_database().get_user(user_id)


def user_by_email(email: str) -> dict[str, Any] | None:
    _warn_legacy("database.user_by_email")
    return _get_default_database().user_by_email(email)


def user_by_verified_email(email: str) -> dict[str, Any] | None:
    _warn_legacy("database.user_by_verified_email")
    return _get_default_database().user_by_verified_email(email)


def create_user(email: str | None = None, name: str | None = None) -> int:
    _warn_legacy("database.create_user")
    return _get_default_database().create_user(email, name)


def session_epoch(user_id: int) -> int | None:
    _warn_legacy("database.session_epoch")
    return _get_default_database().session_epoch(user_id)


def bump_session_epoch(user_id: int) -> int:
    _warn_legacy("database.bump_session_epoch")
    return _get_default_database().bump_session_epoch(user_id)


def find_oauth_account(provider: str, subject: str) -> dict[str, Any] | None:
    _warn_legacy("database.find_oauth_account")
    return _get_default_database().find_oauth_account(provider, subject)


def link_account(user_id: int, identity: Any) -> int:
    _warn_legacy("database.link_account")
    return _get_default_database().link_account(user_id, identity)


def touch_oauth_login(account_id: int) -> None:
    _warn_legacy("database.touch_oauth_login")
    _get_default_database().touch_oauth_login(account_id)


def unlink_account(user_id: int, provider: str) -> bool:
    _warn_legacy("database.unlink_account")
    return _get_default_database().unlink_account(user_id, provider)


def list_oauth_accounts(user_id: int) -> list[dict[str, Any]]:
    _warn_legacy("database.list_oauth_accounts")
    return _get_default_database().list_oauth_accounts(user_id)


def verified_emails(user_id: int) -> list[str]:
    _warn_legacy("database.verified_emails")
    return _get_default_database().verified_emails(user_id)


def pending_invites(user_id: int) -> list[dict[str, Any]]:
    _warn_legacy("database.pending_invites")
    return _get_default_database().pending_invites(user_id)
