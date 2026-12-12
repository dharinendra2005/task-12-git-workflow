"""Strict input validation helpers for registration and login payloads."""

import re

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")
EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
SPECIAL_CHAR_PATTERN = re.compile(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]")


def validate_username(username: str) -> str:
    """Validate and normalize a username.

    Args:
        username: Raw username input string.

    Returns:
        Trimmed valid username.

    Raises:
        ValueError: If username is blank or outside 3-32 allowed characters.
    """
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username cannot be empty.")

    cleaned = username.strip()
    if not USERNAME_PATTERN.fullmatch(cleaned):
        raise ValueError(
            "Username must be 3-32 characters and contain only letters, digits, '_' or '-'."
        )
    return cleaned


def validate_email(email: str) -> str:
    """Validate and normalize an email address to lowercase.

    Args:
        email: Raw email input string.

    Returns:
        Normalized lowercase email address.

    Raises:
        ValueError: If email is empty, exceeds 254 characters, or is malformed.
    """
    if not isinstance(email, str) or not email.strip():
        raise ValueError("Email cannot be empty.")

    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not EMAIL_PATTERN.fullmatch(cleaned):
        raise ValueError("Invalid email address format.")
    return cleaned


def validate_password_strength(password: str) -> str:
    """Validate password presence, length, byte limit, and complexity rules.

    Args:
        password: Raw password input string.

    Returns:
        Validated password string (unmodified).

    Raises:
        ValueError: If password is empty, too short, exceeds 72 UTF-8 bytes
            (bcrypt limit), or lacks required character classes.
    """
    if not isinstance(password, str) or not password.strip():
        raise ValueError("Password cannot be empty.")

    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")

    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must not exceed 72 bytes.")

    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_special = bool(SPECIAL_CHAR_PATTERN.search(password))

    if not (has_upper and has_lower and has_digit and has_special):
        raise ValueError(
            "Password must include uppercase, lowercase, digit, and special characters."
        )
    return password


def validate_login_credentials(username: str, password: str) -> tuple[str, str]:
    """Validate basic non-empty login fields without leaking policy details."""
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username cannot be empty.")
    if not isinstance(password, str) or not password.strip():
        raise ValueError("Password cannot be empty.")
    return username.strip(), password
