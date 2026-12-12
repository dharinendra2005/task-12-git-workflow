"""Cryptographic password hashing, JWT token handling, and login rate limiting."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import time
from typing import Deque, Dict, Optional

import bcrypt
import jwt


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password using bcrypt with a random per-password salt."""
    salt = bcrypt.gensalt(rounds=12)
    hashed_bytes = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed_bytes.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Safely verify a plain-text password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ValueError:
        return False


def create_access_token(
    user_id: int,
    username: str,
    secret_key: str,
    expires_minutes: int = 30,
) -> str:
    """Create a signed HS256 JWT access token for an authenticated user."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret_key, algorithm="HS256")


def decode_access_token(token: str, secret_key: str) -> Optional[Dict[str, object]]:
    """Decode and verify a JWT access token; returns None if invalid or expired."""
    try:
        return jwt.decode(token, secret_key, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


class LoginRateLimiter:
    """In-memory sliding-window rate limiter for failed login attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: Dict[str, Deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - self.window_seconds
        bucket = self._attempts[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def is_blocked(self, key: str) -> bool:
        """Return True when failed attempts within the window reach max_attempts."""
        now = time.monotonic()
        self._prune(key, now)
        return len(self._attempts[key]) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        """Record a failed login timestamp for the given client/username key."""
        now = time.monotonic()
        self._prune(key, now)
        self._attempts[key].append(now)

    def reset(self, key: Optional[str] = None) -> None:
        """Clear attempts for a specific key, or all keys when key is None."""
        if key is None:
            self._attempts.clear()
        else:
            self._attempts.pop(key, None)
