"""INITIAL AI-GENERATED LOGIN BACKEND DRAFT (INTENTIONALLY INSECURE).

WARNING:
    This file preserves the unreviewed AI-generated login code created at the
    start of Task 11 for educational before-and-after comparison ONLY.
    It contains deliberate security vulnerabilities:
      1. SQL Injection via f-string SQL query concatenation.
      2. Plain-text password storage and direct string comparison.
      3. Missing input validation (empty/malformed usernames, emails, passwords).
      4. Hardcoded secret / no rate limiting / raw database error leakage.

    DO NOT deploy or run this file in production. Use `app.py` instead.
"""

import sqlite3
from fastapi import FastAPI, HTTPException

insecure_app = FastAPI(title="Insecure AI Draft (Reference Only)")


def init_insecure_db(conn: sqlite3.Connection) -> None:
    """Create the sample users table on the given SQLite connection."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT UNIQUE,
            password TEXT
        )
        """
    )
    conn.commit()


def insecure_register(conn: sqlite3.Connection, username: str, email: str, password: str) -> dict:
    """Insecurely register a user using string-formatted SQL and plain-text passwords."""
    # VULNERABILITY 1 & 2 & 3: No input validation, plain-text password, SQL injection!
    query = (
        f"INSERT INTO users (username, email, password) "
        f"VALUES ('{username}', '{email}', '{password}')"
    )
    try:
        conn.execute(query)
        conn.commit()
        return {"message": "Registered", "username": username, "password": password}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))  # Leaks raw DB details


def insecure_login(conn: sqlite3.Connection, username: str, password: str) -> dict:
    """Insecurely authenticate using string-concatenated SQL (SQLi bypassable!)."""
    # VULNERABILITY: Input like "' OR '1'='1" bypasses password verification completely!
    query = (
        f"SELECT id, username, email, password FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )
    cursor = conn.execute(query)
    row = cursor.fetchone()
    if row:
        return {"status": "logged_in", "username": row[1], "email": row[2]}
    return {"status": "failed"}
