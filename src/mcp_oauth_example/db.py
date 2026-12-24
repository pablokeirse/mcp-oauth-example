"""SQLite storage: users, OAuth state and the practice log."""

import hashlib
import os
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    salt BLOB NOT NULL,
    password_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    info TEXT NOT NULL
);
-- A login that has started but not finished: the user is looking at the login page.
CREATE TABLE IF NOT EXISTS pending_logins (
    id_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    params TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    params TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
-- All tokens that come from one login share a family_id, so they can be revoked together.
CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    family_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    scopes TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family_id);
CREATE TABLE IF NOT EXISTS practice (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    day TEXT NOT NULL,
    topic TEXT NOT NULL,
    minutes INTEGER NOT NULL,
    notes TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS practice_user_day ON practice(user_id, day);
"""


def hash_token(token: str) -> str:
    """Tokens are long and random, so a plain SHA-256 is enough. Passwords need scrypt instead."""
    return hashlib.sha256(token.encode()).hexdigest()


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=5)


class Database:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = path
        with self.connect() as con:
            con.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """One connection per operation: commit on success, roll back on an exception."""
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        try:
            with con:
                yield con
        finally:
            con.close()

    def add_user(self, username: str, password: str) -> int:
        salt = secrets.token_bytes(16)
        with self.connect() as con:
            cur = con.execute(
                "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
                (username, salt, hash_password(password, salt)),
            )
            return cur.lastrowid

    def check_password(self, username: str, password: str) -> int | None:
        """Return the user's id, or None if the username or password is wrong."""
        with self.connect() as con:
            row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # Hash even when the user doesn't exist, so response time doesn't reveal usernames.
        salt = row["salt"] if row else bytes(16)
        expected = row["password_hash"] if row else bytes(64)
        matches = secrets.compare_digest(hash_password(password, salt), expected)
        return row["id"] if row and matches else None

    def add_practice(self, user_id: int, day: str, topic: str, minutes: int, notes: str) -> int:
        with self.connect() as con:
            cur = con.execute(
                "INSERT INTO practice (user_id, day, topic, minutes, notes) VALUES (?, ?, ?, ?, ?)",
                (user_id, day, topic, minutes, notes),
            )
            return cur.lastrowid

    def list_practice(self, user_id: int, topic: str | None, limit: int) -> list[sqlite3.Row]:
        with self.connect() as con:
            return con.execute(
                """SELECT id, day, topic, minutes, notes FROM practice
                   WHERE user_id = :user AND (:topic IS NULL OR topic = :topic COLLATE NOCASE)
                   ORDER BY day DESC, id DESC LIMIT :limit""",
                {"user": user_id, "topic": topic, "limit": limit},
            ).fetchall()

    def practice_totals(self, user_id: int, since: str) -> list[sqlite3.Row]:
        with self.connect() as con:
            return con.execute(
                """SELECT topic, SUM(minutes) AS minutes, COUNT(*) AS sessions FROM practice
                   WHERE user_id = ? AND day >= ?
                   GROUP BY topic COLLATE NOCASE ORDER BY minutes DESC""",
                (user_id, since),
            ).fetchall()
