"""Environment-driven application configuration for the secure login backend.

Loads settings from `.env` (if present) via `python-dotenv` without hardcoding
static secrets in source code.
"""

from dataclasses import dataclass
import os
import secrets

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    """Runtime configuration values loaded from environment variables."""

    secret_key: str
    db_path: str
    access_token_expire_minutes: int
    rate_limit_max_attempts: int
    rate_limit_window_seconds: int


def load_settings() -> Settings:
    """Build application settings from environment variables.

    If `AUTH_SECRET_KEY` is not set (e.g., local test run), an ephemeral random
    key is generated for the current process instead of hardcoding a static key.
    """
    raw_secret = os.getenv("AUTH_SECRET_KEY", "").strip()
    if not raw_secret or raw_secret == "replace-with-a-random-32-byte-secret-key":
        secret_key = secrets.token_urlsafe(32)
    else:
        secret_key = raw_secret

    return Settings(
        secret_key=secret_key,
        db_path=os.getenv("AUTH_DB_PATH", "auth_app.db").strip() or "auth_app.db",
        access_token_expire_minutes=max(1, int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))),
        rate_limit_max_attempts=max(1, int(os.getenv("RATE_LIMIT_MAX_ATTEMPTS", "5"))),
        rate_limit_window_seconds=max(1, int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))),
    )
