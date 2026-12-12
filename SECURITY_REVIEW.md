# Security Review Report — AI-Generated Login Backend (Task 11)

## 1. Introduction

AI coding assistants optimize for code that *looks* functional quickly—often generating simplified prototypes that omit critical security controls. In **Task 11 – Security Review of AI Code**, we started with an unreviewed AI-generated login backend ([`vulnerable_login.py`](./vulnerable_login.py)), performed a structured security audit, fixed every vulnerability across modular components ([`database.py`](./database.py), [`validators.py`](./validators.py), [`security.py`](./security.py), [`config.py`](./config.py), [`app.py`](./app.py)), and verified every fix with an automated `pytest` security suite ([`test_security.py`](./test_security.py)).

---

## 2. Summary of Original Vulnerabilities (`vulnerable_login.py`)

| Vulnerability | Risk Level | Where Found | Impact |
| :--- | :--- | :--- | :--- |
| **SQL Injection** | Critical | `insecure_register()`, `insecure_login()` | Attackers can bypass authentication with `"admin' --"` or manipulate SQL queries. |
| **Plain-Text Password Storage** | Critical | `insecure_register()`, `insecure_login()` | Anyone reading the database or logs sees every user's actual password; password returned in registration response. |
| **Missing Input Validation** | High | `insecure_register()`, `insecure_login()` | Empty usernames, malformed emails, and blank/1-char passwords are accepted. |
| **Information Leakage & Missing Controls** | High | `insecure_register()` + global config | Raw SQLite exceptions returned via HTTP 500; no rate limiting; no session tokens. |

---

## 3. Detailed Vulnerability Analysis & Before/After Fixes

### A. SQL Injection

- **Problem (Why it happens):**
  In `vulnerable_login.py`, user input was inserted directly into SQL strings using Python f-strings. When an attacker submits `username = "admin' --"`, the SQL database interprets the `' --` characters as SQL syntax, commenting out the password check (`AND password = ...`) and logging the attacker in as `admin` without knowing the password.
- **Before (`vulnerable_login.py`):**
  ```python
  query = (
      f"SELECT id, username, email, password FROM users "
      f"WHERE username = '{username}' AND password = '{password}'"
  )
  cursor = conn.execute(query)
  ```
- **After (`database.py`):**
  ```python
  row = conn.execute(
      """
      SELECT id, username, email, password_hash, created_at
      FROM users
      WHERE username = ?
      """,
      (username,),
  ).fetchone()
  ```
- **Explanation of the Fix:**
  Parameterized queries (`?` placeholders) pass user input separately from the SQL command. SQLite treats the input strictly as literal data, never as executable SQL syntax. In addition, `validators.py` rejects special characters in usernames during registration.

---

### B. Plain-Text Password Storage

- **Problem (Why it happens):**
  `vulnerable_login.py` saved raw passwords directly into SQLite (`password TEXT`) and even echoed `"password": password` back in the registration JSON response. If the database is leaked, backed up, or inspected, every user's password is immediately exposed—including passwords users may reuse on other websites.
- **Before (`vulnerable_login.py`):**
  ```python
  query = (
      f"INSERT INTO users (username, email, password) "
      f"VALUES ('{username}', '{email}', '{password}')"
  )
  ...
  return {"message": "Registered", "username": username, "password": password}
  ```
- **After (`security.py` & `app.py`):**
  ```python
  def hash_password(plain_password: str) -> str:
      salt = bcrypt.gensalt(rounds=12)
      hashed_bytes = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
      return hashed_bytes.decode("utf-8")

  def verify_password(plain_password: str, password_hash: str) -> bool:
      return bcrypt.checkpw(
          plain_password.encode("utf-8"),
          password_hash.encode("utf-8"),
      )
  ```
- **Explanation of the Fix:**
  `bcrypt` generates a unique random salt per password and runs an intentionally slow key-derivation hash (`$2b$12$...`). Only `password_hash` is stored in SQLite, passwords are never logged or returned in API responses, and login verifies the password safely with `bcrypt.checkpw`.

---

### C. Missing Input Validation

- **Problem (Why it happens):**
  `vulnerable_login.py` accepted blank usernames (`"   "`), invalid emails (`"not-an-email"`), and empty or weak passwords (`""`, `"123"`). Unvalidated inputs cause corrupted records, unexpected errors, and weak accounts.
- **Before (`vulnerable_login.py`):**
  ```python
  def insecure_register(conn, username: str, email: str, password: str) -> dict:
      # Directly inserts whatever strings were passed, even empty or malformed values
  ```
- **After (`validators.py`):**
  - `validate_username`: Trims whitespace and requires 3–32 characters matching `^[a-zA-Z0-9_-]{3,32}$`.
  - `validate_email`: Normalizes to lowercase, limits to 254 chars, and checks standard email format.
  - `validate_password_strength`: Requires non-empty password, length `>= 8`, UTF-8 byte length `<= 72` (respecting bcrypt's 72-byte input limit), plus uppercase, lowercase, digit, and special characters.
- **Explanation of the Fix:**
  Invalid inputs are rejected early at the API boundary (`HTTP 422`) with clear, safe validation messages before reaching the database or hashing layer.

---

## 4. Additional Security Improvements

1. **Environment-Based Configuration ([`config.py`](./config.py) & [`.env.example`](./.env.example)):**
   - Settings load via `python-dotenv`. No static secret keys or passwords are hardcoded—if `AUTH_SECRET_KEY` is unset locally, `secrets.token_urlsafe(32)` generates an ephemeral per-process key.
2. **Login Attempt Rate Limiting (`LoginRateLimiter` in [`security.py`](./security.py)):**
   - Tracks failed login attempts per `(client_ip, username)` over a sliding window (default: 5 failed attempts per 60 seconds) and returns `429 Too Many Requests` to slow brute-force attacks.
3. **Safe, Generic Error Responses ([`database.py`](./database.py) & [`app.py`](./app.py)):**
   - Unknown username and wrong password both return the identical `401` message `"Invalid username or password."` (prevents username enumeration).
   - Unexpected SQLite errors are caught by `DatabaseOperationError` and mapped to a generic HTTP `500` message without exposing SQL syntax or table names.
4. **Signed JWT Session Tokens (`create_access_token` / `decode_access_token`):**
   - Successful login issues an `HS256` JWT token with `iat` and `exp` claims used by the protected `GET /me` endpoint.

---

## 5. Security Testing Results (`pytest`)

Executed inside a clean virtual environment (`Python 3.14.3`, `pytest 9.2.0`):

```text
.\.venv\Scripts\python.exe -m pytest -v test_security.py
```

| # | Test Case | Expected Outcome | Result |
| :--- | :--- | :--- | :--- |
| 1 | Successful user registration | `201 Created`, normalized email, no password fields | PASSED |
| 2 | Successful login + `GET /me` | `200 OK`, Bearer JWT works on `/me` | PASSED |
| 3 | Login failure with incorrect password | `401 Unauthorized`, generic message | PASSED |
| 4 | Duplicate username / email registration | `409 Conflict` | PASSED |
| 5 | Empty username on `/register` & `/login` | `422` rejected | PASSED |
| 6 | Invalid email formats | `422` rejected | PASSED |
| 7 | Empty and weak passwords | `422` rejected | PASSED |
| 8 | SQL injection (`admin' --`, `' OR '1'='1`, `DROP TABLE`) | Exploitable in `vulnerable_login.py`; blocked (`401`/`422`) in `app.py`; DB intact | PASSED |
| 9 | Password hash verification | `verify_password` returns `True` only for matching password | PASSED |
| 10 | Plain-text password check in SQLite DB | Raw DB `password_hash` starts with `$2` (`bcrypt`) and excludes plain text | PASSED |
| 11 | Login brute-force rate limiting | `429 Too Many Requests` after exceeding `max_attempts` | PASSED |
| 12 | Invalid/missing JWT on `/me` | `401 Unauthorized` | PASSED |

**Actual Summary:** `12 passed, 1 warning in 9.28s` *(the single warning is a Starlette `TestClient` library deprecation notice about `httpx` vs `httpx2`, not in application code)*.

---

## 6. Why AI-Generated Code Requires Human Security Review

1. **AI optimizes for "works on the happy path":** Prompts like "write a login API" frequently generate string-interpolated SQL and plain-text comparisons to keep the snippet short.
2. **AI does not know your threat model:** It won't automatically add rate limiting, generic anti-enumeration messages, or environment-driven secrets unless you explicitly specify and verify them.
3. **Subtle library traps exist:** For example, `bcrypt` silently truncates passwords longer than 72 bytes unless validated, and `passlib` breaks on Python 3.13/3.14 due to the removed `crypt` module.
4. **Security cannot be assumed:** Automated tests—including real exploit attempts like SQL injection and raw DB inspection—must verify that protections actually hold.

---

## 7. Remaining Security Limitations (Not Production-Ready Without Assessment)

- **In-memory rate limiter:** Resets on server restart and does not share state across multiple worker processes (production deployments typically use Redis).
- **Transport security:** Local development runs over HTTP; production deployments require HTTPS/TLS termination.
- **SQLite concurrency & session revocation:** Single-file SQLite and stateless JWTs (without a token revocation list, MFA, or email verification) are intended for learning and internship evaluation, not production deployment without a formal security assessment.

---

## 8. Conclusion

Reviewing AI-generated code caught critical SQL injection, plain-text password, and validation vulnerabilities that would have been invisible from happy-path manual testing alone. Combining parameterized SQLite queries, `bcrypt` hashing, strict validation, rate limiting, environment configuration, and automated `pytest` security tests creates a clean, verifiable foundation for secure backend engineering.
