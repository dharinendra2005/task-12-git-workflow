# Task 11 – Security Review of AI Code (Secure FastAPI Login Backend)

A beginner-friendly, security-reviewed Python **FastAPI** authentication backend demonstrating how to identify, fix, and test common vulnerabilities in AI-generated code (**SQL injection**, **plain-text password storage**, **missing input validation**, **hardcoded secrets**, and **missing rate limiting**).

---

## Project Description

In **Internship Task 11 – Security Review of AI Code**, we first examine an intentionally insecure AI-generated login prototype ([`vulnerable_login.py`](./vulnerable_login.py)) and then build a cleanly structured, secured FastAPI backend ([`app.py`](./app.py)) with parameterized SQLite queries, `bcrypt` password hashing, strict input validation, signed JWT tokens, sliding-window login rate limiting, and 12 automated `pytest` security tests.

Full vulnerability explanations and before-and-after code comparisons are in [`SECURITY_REVIEW.md`](./SECURITY_REVIEW.md).

---

## Features

- **User Registration (`POST /register`):** Validates username, email, and password strength; prevents duplicate accounts (`409 Conflict`); hashes passwords using `bcrypt` (12 salt rounds).
- **Secure Login (`POST /login`):** Protects against SQL injection with parameterized SQLite queries (`?`), verifies `bcrypt` hashes, enforces sliding-window rate limiting (`429 Too Many Requests`), and issues signed `HS256` JWT tokens.
- **Protected Session Endpoint (`GET /me`):** Requires a valid `Authorization: Bearer <token>` header and returns only public user fields (never password hashes).
- **Authenticated Password Change (`POST /change-password` — Task 12):** Allows signed-in users to rotate passwords securely after verifying their current password and validating new password strength.
- **Safe Error Handling:** Returns generic `"Invalid username or password."` errors and masks internal database exceptions.
- **Educational Vulnerable Draft (`vulnerable_login.py`):** Preserved for side-by-side security demonstration and automated SQLi proof-of-exploit testing.

---

## Technologies Used

- **Python 3.14** (compatible with Python 3.10+)
- **FastAPI & Uvicorn** (REST API & ASGI server)
- **Pydantic** (request schema validation)
- **SQLite (`sqlite3`)** (parameterized relational storage)
- **bcrypt** (salted password hashing)
- **PyJWT** (signed JWT access tokens)
- **python-dotenv** (`.env` configuration loading)
- **pytest & httpx** (automated security testing via FastAPI `TestClient`)

---

## Project Folder Structure

```text
Task11-Security-Review-of-AI-Code/
├── .env.example             # Safe environment variable template (no real secrets)
├── .gitignore               # Excludes .venv, __pycache__, .env, and *.db files
├── README.md                       # Project documentation and setup guide
├── SECURITY_REVIEW.md              # Detailed vulnerability audit and before/after fixes
├── TASK12_GIT_WORKFLOW_REPORT.md   # Task 12 feature branch, commits, PR & code review report
├── requirements.txt         # Python dependencies
├── vulnerable_login.py      # Initial insecure AI-generated draft (reference only)
├── config.py                # Environment-driven configuration loader
├── database.py              # Parameterized SQLite repository
├── validators.py            # Username, email, and password validation rules
├── security.py              # bcrypt hashing, JWT helpers, and LoginRateLimiter
├── app.py                   # Secured FastAPI application
└── test_security.py         # 12 automated pytest security tests
```

---

## Installation Instructions

### 1. Clone the repository
```bash
git clone https://github.com/dharinendra2005/Task11-Security-Review-of-AI-Code.git
cd Task11-Security-Review-of-AI-Code
```

### 2. Create and activate a virtual environment
On **Windows (PowerShell)**:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

On **macOS / Linux**:
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

---

## Environment Setup

Copy `.env.example` to `.env` locally (never commit `.env`):
```powershell
# Windows (PowerShell)
Copy-Item .env.example .env
```
```bash
# macOS / Linux
cp .env.example .env
```
Generate a strong random `AUTH_SECRET_KEY`:
```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```
Paste that value into `.env`. (If `AUTH_SECRET_KEY` is left unset locally, `config.py` generates an ephemeral random key per process rather than hardcoding a static secret.)

---

## How to Run the Application

Start the FastAPI server:
```bash
uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```

Interactive API docs will be available at `http://127.0.0.1:8000/docs`.

---

## How to Run Security Tests

Run the full `pytest` suite inside your activated virtual environment:
```bash
pytest -v test_security.py
```

**Observed Output (Task 12 feature branch):**
```text
14 passed, 1 warning in 15.59s
```

---

## Example API Usage

### 1. Register a User (`POST /register`)
```bash
curl -X POST http://127.0.0.1:8000/register \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"asha_dev\",\"email\":\"asha@example.com\",\"password\":\"StrongPass!123\"}"
```

### 2. Log In (`POST /login`)
```bash
curl -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"asha_dev\",\"password\":\"StrongPass!123\"}"
```

### 3. Fetch Current User (`GET /me`)
```bash
curl http://127.0.0.1:8000/me \
  -H "Authorization: Bearer <access_token>"
```

### 4. Change Password (`POST /change-password` — Task 12 Feature)
```bash
curl -X POST http://127.0.0.1:8000/change-password \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d "{\"current_password\":\"StrongPass!123\",\"new_password\":\"NewStrong!456\"}"
```

---

## Task 12 – Git Workflow with AI

This repository also includes **Internship Task 12 – Git Workflow with AI** on feature branch `feature/task-12-git-workflow`:

- **Feature Branch:** `feature/task-12-git-workflow` (branched from `main`)
- **Changes Implemented:** Added authenticated `POST /change-password` in `app.py`, parameterized `get_password_hash_by_id` and `update_password_hash` in `database.py`, and 2 new `pytest` security tests (`test_13` & `test_14`) in `test_security.py`.
- **Git Workflow Followed:** `main` -> create feature branch -> implement feature -> review AI suggestions -> run all 14 tests -> make small conventional commits -> push branch & prepare Pull Request (awaiting approval before merging into `main`).
- **Commit Message Examples:**
  - `feat(db): add parameterized password hash lookup and update queries`
  - `feat(auth): add authenticated POST /change-password endpoint`
  - `test(security): add pytest tests for password change flow and validation`
- **Pull Request & Code Review Details:** See [`TASK12_GIT_WORKFLOW_REPORT.md`](./TASK12_GIT_WORKFLOW_REPORT.md) for the complete PR description, line-by-line review notes, and testing evidence.
- **What I Learned (Task 12):** Keeping new features on a dedicated branch protects `main`, small Conventional Commits clarify every change for reviewers, and human review of AI-generated code and commit messages prevents subtle security and documentation mistakes.

---

## Security Features Implemented

- Parameterized SQLite queries (`?`) eliminating SQL injection.
- `bcrypt` password hashing with random salts and 72-byte length guard.
- Strict regex & complexity validation for usernames, emails, and passwords.
- Sliding-window login rate limiting (`429 Too Many Requests`).
- Generic error messages preventing username enumeration and SQL schema leakage.
- Environment-based configuration with zero hardcoded credentials.

> **Disclaimer:** This project is built for educational and internship evaluation purposes. Before any production deployment, a full security assessment (TLS/HTTPS, distributed rate limiting, token revocation, and security headers) is required.

---

## What I Learned

1. **AI-generated auth code cannot be trusted without review:** Unreviewed AI snippets easily introduce SQL injection and plain-text password bugs.
2. **Prove vulnerabilities and fixes with tests:** Testing real SQL injection payloads (`"admin' --"`) and inspecting raw SQLite rows confirms protections truly work.
3. **Defense-in-depth matters:** Combining input validation, parameterized SQL, `bcrypt` hashing, rate limiting, and safe error handling protects against multiple attack vectors at once.
