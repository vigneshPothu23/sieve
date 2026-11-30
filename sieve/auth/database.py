"""SQLite storage for Sieve authentication and audit records."""
from __future__ import annotations
import os
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def database_path() -> Path:
    configured = os.environ.get("SIEVE_AUTH_DB_PATH", "").strip()
    path = Path(configured).expanduser() if configured else ROOT / "data" / "sieve_auth.db"
    if not path.is_absolute():
        path = ROOT / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path

class _Connection(sqlite3.Connection):
    """Commits or rolls back at the end of a ``with`` block, then closes the connection.

    Closing matters on Windows: an open connection keeps the database file locked, so the file cannot be deleted or
    replaced until the connection is released.
    """

    def __exit__(self, exc_type, exc, traceback):
        try:
            return super().__exit__(exc_type, exc, traceback)
        finally:
            self.close()


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(database_path(), timeout=30, factory=_Connection)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA journal_mode = WAL")
    return db

def init_db() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            must_change_password INTEGER NOT NULL DEFAULT 1,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            event TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at);
        CREATE INDEX IF NOT EXISTS idx_audit_username ON audit_events(username);
        CREATE TABLE IF NOT EXISTS case_handoffs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            filename TEXT NOT NULL DEFAULT '',
            case_json TEXT NOT NULL,
            case_sha256 TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('pending', 'imported', 'replaced', 'cancelled')),
            created_at TEXT NOT NULL,
            claimed_by TEXT,
            claimed_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_handoff_status ON case_handoffs(status, created_at);
        """)
