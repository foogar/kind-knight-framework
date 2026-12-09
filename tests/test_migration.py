"""Migration from the original checklist schema."""

from __future__ import annotations

import sqlite3
from dataclasses import replace

import pytest

from kind_knight_framework import database
from kind_knight_framework.app import make_app


def test_old_users_table_is_migrated(test_settings, tmp_path):
    old_settings = replace(test_settings, database_path=tmp_path / "old.db")
    conn = sqlite3.connect(old_settings.database_path)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT,
            google_sub TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO users (email, name, google_sub)
        VALUES ('old@example.com', 'Old User', 'google-subject-1');
        CREATE TABLE lists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            is_resettable BOOLEAN DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE list_shares (
            list_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            PRIMARY KEY(list_id, user_id),
            FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE list_invites (
            list_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(list_id, email),
            FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE
        );
        CREATE TABLE tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            list_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            position INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE
        );
        INSERT INTO lists (user_id, title) VALUES (1, 'My list');
        INSERT INTO list_shares (list_id, user_id) VALUES (1, 1);
        INSERT INTO list_invites (list_id, email) VALUES (1, 'old@example.com');
        INSERT INTO tasks (list_id, title) VALUES (1, 'Task one');
        """
    )
    conn.close()

    database.configure(old_settings)
    version = database.init_db()
    assert version == database.SCHEMA_VERSION

    user = database.user_by_email("old@example.com")
    assert user is not None
    assert user["session_epoch"] == 0

    account = database.find_oauth_account("google", "google-subject-1")
    assert account is not None
    assert account["user_id"] == user["id"]

    with database.connection() as conn:
        lists = conn.execute("SELECT * FROM lists").fetchall()
        shares = conn.execute("SELECT * FROM list_shares").fetchall()
        invites = conn.execute("SELECT * FROM list_invites").fetchall()
        tasks = conn.execute("SELECT * FROM tasks").fetchall()
    assert len(lists) == 1
    assert lists[0]["user_id"] == user["id"]
    assert lists[0]["title"] == "My list"
    assert len(shares) == 1
    assert shares[0]["user_id"] == user["id"]
    assert len(invites) == 1
    assert invites[0]["email"] == "old@example.com"
    assert len(tasks) == 1
    assert tasks[0]["title"] == "Task one"


def test_extra_migrations_run_above_base(test_settings, tmp_path):
    settings = replace(test_settings, database_path=tmp_path / "extra.db")
    database.configure(settings)
    applied: list[int] = []

    def first(conn):
        conn.execute("CREATE TABLE app_first (id INTEGER)")
        applied.append(6)

    def second(conn):
        conn.execute("CREATE TABLE app_second (id INTEGER)")
        applied.append(7)

    assert database.init_db(extra_migrations={6: first, 7: second}) == 7
    assert applied == [6, 7]

    with database.connection() as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {"app_first", "app_second"} <= tables

    # The stored version skips migrations that have already run.
    assert database.init_db(extra_migrations={6: first, 7: second}) == 7
    assert applied == [6, 7]


def test_extra_migration_failure_rolls_back(test_settings, tmp_path):
    settings = replace(test_settings, database_path=tmp_path / "failure.db")
    database.configure(settings)

    def broken(conn):
        conn.execute("CREATE TABLE should_not_survive (id INTEGER)")
        raise RuntimeError("migration failed")

    with pytest.raises(RuntimeError, match="migration failed"):
        database.init_db(extra_migrations={6: broken})

    with database.connection() as conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert version == database.SCHEMA_VERSION
    assert "should_not_survive" not in tables


def test_init_db_never_lowers_the_version(test_settings, tmp_path):
    settings = replace(test_settings, database_path=tmp_path / "keep.db")
    database.configure(settings)

    def extra(conn):
        conn.execute("CREATE TABLE app_keep (id INTEGER)")

    assert database.init_db(extra_migrations={6: extra}) == 6
    assert database.init_db() == 6


def test_extra_migration_versions_must_be_above_base(test_settings, tmp_path):
    settings = replace(test_settings, database_path=tmp_path / "bad.db")
    database.configure(settings)
    with pytest.raises(ValueError):
        database.init_db(extra_migrations={database.SCHEMA_VERSION: lambda conn: None})


def test_make_app_runs_app_migrations(test_settings):
    def extra(conn):
        conn.execute("CREATE TABLE app_via_app (id INTEGER)")

    app = make_app(
        test_settings,
        migrations={6: extra},
        validate_sessions=False,
    )
    app.ensure_initialized()
    with database.connection() as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "app_via_app" in tables


def test_make_app_migrates_on_startup(test_settings, tmp_path):
    old_settings = replace(test_settings, database_path=tmp_path / "startup.db")
    conn = sqlite3.connect(old_settings.database_path)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT,
            google_sub TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO users (email, name, google_sub)
        VALUES ('startup@example.com', 'Startup', 'startup-subject');
        """
    )
    conn.close()

    app = make_app(old_settings, validate_sessions=False)
    app.ensure_initialized()  # lifespan startup / first request trigger
    user = database.user_by_email("startup@example.com")
    assert user is not None
    account = database.find_oauth_account("google", "startup-subject")
    assert account is not None
    assert account["user_id"] == user["id"]


def test_user_without_google_sub_migrates(test_settings, tmp_path):
    old_settings = replace(test_settings, database_path=tmp_path / "no-sub.db")
    conn = sqlite3.connect(old_settings.database_path)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT,
            google_sub TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO users (email, name, google_sub)
        VALUES ('local@example.com', 'Local User', NULL);
        """
    )
    conn.close()

    database.configure(old_settings)
    database.init_db()

    user = database.user_by_email("local@example.com")
    assert user is not None
    assert user["session_epoch"] == 0
    assert database.list_oauth_accounts(user["id"]) == []


def test_duplicate_google_sub_blocks_migration(test_settings, tmp_path):
    old_settings = replace(test_settings, database_path=tmp_path / "dupe-sub.db")
    conn = sqlite3.connect(old_settings.database_path)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT,
            google_sub TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO users (email, name, google_sub)
        VALUES ('one@example.com', 'One', 'same-subject');
        INSERT INTO users (email, name, google_sub)
        VALUES ('two@example.com', 'Two', 'same-subject');
        """
    )
    conn.close()

    database.configure(old_settings)
    with pytest.raises(RuntimeError, match="duplicate google_sub"):
        database.init_db()

    with database.connection() as conn:
        rows = conn.execute("SELECT google_sub FROM users ORDER BY id").fetchall()
    assert [row["google_sub"] for row in rows] == [
        "same-subject",
        "same-subject",
    ]


def test_case_insensitive_duplicate_emails_block_migration(test_settings, tmp_path):
    old_settings = replace(test_settings, database_path=tmp_path / "dupes.db")
    conn = sqlite3.connect(old_settings.database_path)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT,
            google_sub TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO users (email, name) VALUES ('Same@example.com', 'One');
        INSERT INTO users (email, name) VALUES ('same@example.com', 'Two');
        """
    )
    conn.close()

    database.configure(old_settings)
    with pytest.raises(RuntimeError, match="duplicate emails"):
        database.init_db()

    # The transaction rolls back, leaving the original table intact.
    with database.connection() as conn:
        rows = conn.execute("SELECT email FROM users ORDER BY id").fetchall()
    assert [row["email"] for row in rows] == [
        "Same@example.com",
        "same@example.com",
    ]
