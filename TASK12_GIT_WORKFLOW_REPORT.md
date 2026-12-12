# Task 12 – Git Workflow with AI Report

## 1. Objective

Practice a disciplined, professional Git feature-branch workflow on an existing Python FastAPI project (`Task11-Security-Review-of-AI-Code`): branch off `main`, implement a small useful feature without breaking existing behaviour, test thoroughly with `pytest`, write clear AI-assisted Conventional Commits, prepare a complete Pull Request description, and review every line of changed code before merging.

---

## 2. Git Workflow Followed

```text
main (0c171f3 - Task 11 baseline, 12 tests passing)
  |
  v
Create Feature Branch: git checkout -b feature/task-12-git-workflow
  |
  v
Implement Feature: database.py + app.py (POST /change-password)
  |
  v
Review AI Suggestions & Add Tests: test_security.py (14 tests total)
  |
  v
Run All Tests: pytest -v test_security.py -> 14 passed
  |
  v
Make Small Conventional Commits: 9f6f430 -> 38c6e74 -> bb1e384 -> docs commit
  |
  v
Push Feature Branch & Prepare Pull Request -> Await Review & Approval before Merge
```

---

## 3. Feature Implemented (`POST /change-password`)

Added an authenticated password-rotation endpoint so signed-in users can safely change their password without direct database access:

1. **`database.py` (`UserRepository`):**
   - `get_password_hash_by_id(user_id)` — Fetches only `password_hash` using a parameterized SQLite query (`WHERE id = ?`).
   - `update_password_hash(user_id, new_password_hash)` — Updates `password_hash` via `UPDATE users SET password_hash = ? WHERE id = ?`.
2. **`app.py` (`ChangePasswordRequest` & `POST /change-password`):**
   - Requires a valid Bearer JWT token (`Depends(get_current_user)`).
   - Rejects blank `current_password` (`422`), verifies `current_password` against the stored `bcrypt` hash (`401` on mismatch), validates `new_password` complexity (`422`), blocks reusing the same password (`422`), hashes the new password with `bcrypt`, and updates SQLite.
3. **`test_security.py`:**
   - Added `test_13_change_password_success_and_login_with_new_password` and `test_14_change_password_rejects_wrong_weak_same_and_unauthenticated`.

---

## 4. AI-Generated Commit Messages vs. Reviewed Final Messages

| Commit | Initial AI Draft | Reviewed Final Conventional Commit | Why Edited |
| :--- | :--- | :--- | :--- |
| `9f6f430` | `updated database.py with password functions` | `feat(db): add parameterized password hash lookup and update queries` | Uses `feat(db)` scope and highlights parameterized queries accurately. |
| `38c6e74` | `added change password route in app.py` | `feat(auth): add authenticated POST /change-password endpoint` | Specifies exact HTTP method, path, and auth requirement. |
| `bb1e384` | `added tests for password change` | `test(security): add pytest tests for password change flow and validation` | Clarifies test framework (`pytest`) and scope (flow + validation). |

---

## 5. Pull Request Description (Ready for GitHub PR)

### PR Title
`feat(auth): add authenticated POST /change-password endpoint and security tests`

### Summary of Changes
Adds secure password rotation (`POST /change-password`) on branch `feature/task-12-git-workflow` targeting `main`, backed by parameterized SQLite queries in `database.py`, `bcrypt` verification and strength validation in `app.py`, and 2 new automated `pytest` cases in `test_security.py`.

### Features Implemented
- Parameterized `get_password_hash_by_id` and `update_password_hash` methods in `UserRepository` (`database.py`).
- `ChangePasswordRequest` Pydantic model and `POST /change-password` endpoint (`app.py`).
- Automated `pytest` coverage for happy path, old-password invalidation, raw DB hash verification, and rejection of unauthenticated/wrong/blank/weak/identical password requests (`test_security.py`).

### Files Modified
- `database.py` (`+18` lines)
- `app.py` (`+44` lines)
- `test_security.py` (`+98` lines)
- `README.md` (Task 12 workflow & endpoint documentation)
- `TASK12_GIT_WORKFLOW_REPORT.md` (workflow & review report)

### Testing Performed
Executed `.\.venv\Scripts\python.exe -m pytest -v test_security.py` on `feature/task-12-git-workflow`:
- All **12 existing security tests** passed (registration, login, wrong password, duplicates, empty/invalid inputs, SQLi blocking, `bcrypt` verification, plain-text DB check, rate limiting, `/me` JWT auth).
- Both **2 new password-change tests** passed (`test_13` and `test_14`).
- Total: **`14 passed, 1 warning in 15.59s`** (the 1 warning is Starlette's upstream `httpx` deprecation notice).

### Expected Behaviour
- Authenticated users with a valid Bearer JWT and correct `current_password` can update to a strong, distinct `new_password` (`200 OK`), after which the old password is rejected (`401`) and the new password succeeds (`200`).
- Unauthenticated callers or wrong `current_password` receive `401 Unauthorized`; blank, weak, or identical `new_password` values receive `422 Unprocessable Content`.

### Potential Impact
- Additive change only (`main` endpoints `/health`, `/register`, `/login`, `/me` are untouched).
- **Note:** Existing already-issued JWT tokens remain valid until their `exp` expiry (`30` minutes default) because this app uses stateless JWTs without a revocation blocklist.

### Why the Changes Are Useful
Users need a secure way to rotate credentials without resetting the database. Putting the feature on `feature/task-12-git-workflow` isolates changes from `main` until reviewed and tested.

---

## 6. Code Review & Human Responsibility (Line-by-Line)

- **AI-Assisted Parts:** Initial scaffolding of `POST /change-password`, `UserRepository` helper methods, `test_13`/`test_14`, and draft commit/PR text.
- **Human Review & Verification Performed:**
  1. **`database.py` (`SELECT password_hash ... WHERE id = ?` & `UPDATE users SET password_hash = ? WHERE id = ?`):** Verified `?` placeholders are used (zero string interpolation), preventing SQL injection.
  2. **`app.py` (`Depends(get_current_user)`):** Verified authentication is enforced by FastAPI before any DB query runs.
  3. **`app.py` (`if not payload.current_password or not payload.current_password.strip():`):** Verified blank strings fail fast with `422` instead of wasting a `bcrypt` call.
  4. **`app.py` (`verify_password(payload.current_password, stored_hash)`):** Verified constant-time `bcrypt.checkpw` check and generic `401` error (`"Current password is incorrect."`).
  5. **`app.py` (`validate_password_strength(payload.new_password)` + `new_password == payload.current_password`):** Verified complexity rules and `72`-byte `bcrypt` limit still apply when rotating passwords, and identical passwords are rejected.
  6. **`app.py` (`return {"message": "Password updated successfully."}`):** Verified neither `current_password`, `new_password`, nor `updated_hash` is returned or logged.
  7. **Executed Tests:** Ran `pytest -v test_security.py` locally and observed all 14 tests pass.

---

## 7. Testing Evidence

```text
.\.venv\Scripts\python.exe -m pytest -v test_security.py
14 passed, 1 warning in 15.59s
```

---

## 8. Learning Outcomes & Conclusion

1. **Feature branches protect `main`:** Working on `feature/task-12-git-workflow` keeps `main` always stable and reviewable.
2. **Small commits tell a clear story:** Splitting database, API route, test, and doc commits makes code review and rollbacks effortless.
3. **Human responsibility cannot be delegated:** AI can draft code and commit messages, but the developer is responsible for verifying security, running tests, and confirming every line before opening a PR.
