"""Parameterized SQLite persistence layer for user authentication.

All SQL statements use bound `?` placeholders to prevent SQL injection, and raw
database exceptions are wrapped so internal schema details are never leaked.
"""

from contextlib import contextmanager
import sqlite3
from typing import Any, Dict, Iterator, Optional


class DuplicateUserError(Exception):
    """Raised when a registration attempts to reuse an existing username or email."""


class DatabaseOperationError(Exception):
    """Raised when an unexpected database failure occurs without leaking SQL details."""


class UserRepository:
    """Encapsulates parameterized SQLite operations for user accounts."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.initialize_schema()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            raise
        except sqlite3.Error as exc:
            conn.rollback()
            raise DatabaseOperationError("A database error occurred.") from exc
        finally:
            conn.close()

    def initialize_schema(self) -> None:
        """Create the users table if it does not already exist."""
        with self._connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def create_user(self, username: str, email: str, password_hash: str) -> Dict[str, Any]:
        """Insert a new user record using parameterized SQL and return public fields."""
        try:
            with self._connection() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO users (username, email, password_hash)
                    VALUES (?, ?, ?)
                    """,
                    (username, email, password_hash),
                )
                user_id = cursor.lastrowid
                row = conn.execute(
                    "SELECT id, username, email, created_at FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                return dict(row)
        except sqlite3.IntegrityError as exc:
            raise DuplicateUserError("Username or email is already registered.") from exc

    def get_user_for_login(self, username: str) -> Optional[Dict[str, Any]]:
        """Fetch user credentials by username using a parameterized query."""
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT id, username, email, password_hash, created_at
                FROM users
                WHERE username = ?
                """,
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def get_public_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Fetch non-sensitive user profile fields by ID."""
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT id, username, email, created_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_password_hash_by_id(self, user_id: int) -> Optional[str]:
        """Fetch only the stored bcrypt password hash for an authenticated user ID."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return str(row["password_hash"]) if row else None

    def update_password_hash(self, user_id: int, new_password_hash: str) -> bool:
        """Update a user's stored bcrypt password hash using parameterized SQL."""
        with self._connection() as conn:
            cursor = conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (new_password_hash, user_id),
            )
            return cursor.rowcount > 0
