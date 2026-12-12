"""Pytest security test suite for Task 11 – Security Review of AI Code."""

import sqlite3

from fastapi.testclient import TestClient
import pytest

from app import create_app
from config import Settings
from security import hash_password, verify_password
from vulnerable_login import init_insecure_db, insecure_login, insecure_register


@pytest.fixture()
def test_context(tmp_path):
    """Create an isolated FastAPI TestClient backed by a temporary SQLite DB."""
    db_file = tmp_path / "test_auth.db"
    settings = Settings(
        secret_key="test-only-ephemeral-signing-key-not-used-in-prod",
        db_path=str(db_file),
        access_token_expire_minutes=30,
        rate_limit_max_attempts=3,
        rate_limit_window_seconds=60,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, str(db_file)


def test_1_successful_user_registration(test_context):
    client, _ = test_context
    response = client.post(
        "/register",
        json={
            "username": "asha_dev",
            "email": "Asha@Example.com",
            "password": "StrongPass!123",
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["user"]["username"] == "asha_dev"
    assert data["user"]["email"] == "asha@example.com"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]


def test_2_successful_login_and_authenticated_profile(test_context):
    client, _ = test_context
    client.post(
        "/register",
        json={
            "username": "vikram_k",
            "email": "vikram@example.com",
            "password": "StrongPass!123",
        },
    )

    login_res = client.post(
        "/login",
        json={"username": "vikram_k", "password": "StrongPass!123"},
    )
    assert login_res.status_code == 200
    body = login_res.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert "password_hash" not in body["user"]

    me_res = client.get(
        "/me",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["user"]["username"] == "vikram_k"


def test_3_login_failure_with_incorrect_password(test_context):
    client, _ = test_context
    client.post(
        "/register",
        json={
            "username": "neha_p",
            "email": "neha@example.com",
            "password": "StrongPass!123",
        },
    )
    res = client.post(
        "/login",
        json={"username": "neha_p", "password": "WrongPassword!9"},
    )
    assert res.status_code == 401
    assert res.json()["detail"] == "Invalid username or password."


def test_4_duplicate_user_registration_rejected(test_context):
    client, _ = test_context
    payload = {
        "username": "ravi_01",
        "email": "ravi@example.com",
        "password": "StrongPass!123",
    }
    assert client.post("/register", json=payload).status_code == 201

    dup_username = client.post(
        "/register",
        json={
            "username": "ravi_01",
            "email": "other@example.com",
            "password": "StrongPass!123",
        },
    )
    assert dup_username.status_code == 409

    dup_email = client.post(
        "/register",
        json={
            "username": "ravi_02",
            "email": "ravi@example.com",
            "password": "StrongPass!123",
        },
    )
    assert dup_email.status_code == 409


def test_5_empty_username_rejected(test_context):
    client, _ = test_context
    res_reg = client.post(
        "/register",
        json={"username": "   ", "email": "a@example.com", "password": "StrongPass!123"},
    )
    assert res_reg.status_code == 422

    res_login = client.post(
        "/login",
        json={"username": "", "password": "StrongPass!123"},
    )
    assert res_login.status_code == 422


def test_6_invalid_email_rejected(test_context):
    client, _ = test_context
    for bad_email in ["", "not-an-email", "user@", "@domain.com", "user@domain"]:
        res = client.post(
            "/register",
            json={
                "username": "valid_user",
                "email": bad_email,
                "password": "StrongPass!123",
            },
        )
        assert res.status_code == 422


def test_7_empty_and_weak_password_rejected(test_context):
    client, _ = test_context
    for bad_pwd in ["", "   ", "short1!", "alllowercase1!", "NoDigitsHere!"]:
        res = client.post(
            "/register",
            json={
                "username": "pwd_tester",
                "email": "pwd@example.com",
                "password": bad_pwd,
            },
        )
        assert res.status_code == 422

    res_login = client.post(
        "/login",
        json={"username": "pwd_tester", "password": ""},
    )
    assert res_login.status_code == 422


def test_8_sql_injection_blocked_in_secure_app_and_proven_in_insecure_draft(test_context):
    # First prove that the original AI draft (`vulnerable_login.py`) IS exploitable
    insecure_conn = sqlite3.connect(":memory:")
    init_insecure_db(insecure_conn)
    insecure_register(insecure_conn, "admin", "admin@example.com", "Secret123!")
    bypass_res = insecure_login(insecure_conn, "admin' --", "wrong-password")
    assert bypass_res["status"] == "logged_in"
    assert bypass_res["username"] == "admin"
    insecure_conn.close()

    # Now verify the secured app blocks SQL injection payloads safely
    client, db_file = test_context
    client.post(
        "/register",
        json={
            "username": "admin",
            "email": "admin@example.com",
            "password": "StrongPass!123",
        },
    )

    sqli_payloads = [
        "' OR '1'='1",
        "admin' --",
        "' OR 1=1 --",
        "admin'; DROP TABLE users; --",
    ]
    for sqli in sqli_payloads:
        login_res = client.post("/login", json={"username": sqli, "password": "wrong"})
        assert login_res.status_code == 401

        reg_res = client.post(
            "/register",
            json={"username": sqli, "email": "sqli@example.com", "password": "StrongPass!123"},
        )
        assert reg_res.status_code == 422

    # Confirm the `users` table still exists and admin can still log in legitimately
    ok_res = client.post("/login", json={"username": "admin", "password": "StrongPass!123"})
    assert ok_res.status_code == 200
    assert ok_res.json()["user"]["username"] == "admin"


def test_9_password_hash_verification():
    plain = "SecureArtisan!2026"
    hashed = hash_password(plain)
    assert hashed != plain
    assert hashed.startswith("$2")
    assert verify_password(plain, hashed) is True
    assert verify_password("WrongPassword!2026", hashed) is False
    assert verify_password("", hashed) is False


def test_10_passwords_not_stored_in_plain_text_in_database(test_context):
    client, db_file = test_context
    plain = "UniquePlainSecret!99"
    client.post(
        "/register",
        json={
            "username": "db_inspector",
            "email": "inspector@example.com",
            "password": plain,
        },
    )

    conn = sqlite3.connect(db_file)
    row = conn.execute(
        "SELECT username, password_hash FROM users WHERE username = ?",
        ("db_inspector",),
    ).fetchone()
    conn.close()

    assert row is not None
    stored_hash = row[1]
    assert stored_hash != plain
    assert plain not in stored_hash
    assert stored_hash.startswith("$2")
    assert verify_password(plain, stored_hash) is True


def test_11_login_rate_limiting_blocks_brute_force(test_context):
    client, _ = test_context
    client.post(
        "/register",
        json={
            "username": "rate_target",
            "email": "rate@example.com",
            "password": "StrongPass!123",
        },
    )

    # Configured max_attempts=3 in fixture
    for _ in range(3):
        res = client.post(
            "/login",
            json={"username": "rate_target", "password": "WrongPass!1"},
        )
        assert res.status_code == 401

    blocked = client.post(
        "/login",
        json={"username": "rate_target", "password": "StrongPass!123"},
    )
    assert blocked.status_code == 429


def test_12_protected_me_endpoint_rejects_invalid_tokens(test_context):
    client, _ = test_context
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers={"Authorization": "Bearer invalid.token.here"}).status_code == 401


def test_13_change_password_success_and_login_with_new_password(test_context):
    client, db_file = test_context
    old_pwd = "OldStrong!123"
    new_pwd = "NewStrong!456"

    client.post(
        "/register",
        json={"username": "rotate_user", "email": "rotate@example.com", "password": old_pwd},
    )
    login_res = client.post("/login", json={"username": "rotate_user", "password": old_pwd})
    token = login_res.json()["access_token"]

    change_res = client.post(
        "/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={"current_password": old_pwd, "new_password": new_pwd},
    )
    assert change_res.status_code == 200
    assert change_res.json()["message"] == "Password updated successfully."

    # Old password must no longer work; new password must work
    assert client.post("/login", json={"username": "rotate_user", "password": old_pwd}).status_code == 401
    new_login = client.post("/login", json={"username": "rotate_user", "password": new_pwd})
    assert new_login.status_code == 200

    # Confirm DB stores new bcrypt hash, not plain text
    conn = sqlite3.connect(db_file)
    stored_hash = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        ("rotate_user",),
    ).fetchone()[0]
    conn.close()
    assert stored_hash != new_pwd
    assert stored_hash.startswith("$2")
    assert verify_password(new_pwd, stored_hash) is True


def test_14_change_password_rejects_wrong_weak_same_and_unauthenticated(test_context):
    client, _ = test_context
    old_pwd = "OldStrong!123"

    # Unauthenticated request rejected
    assert (
        client.post(
            "/change-password",
            json={"current_password": old_pwd, "new_password": "NewStrong!456"},
        ).status_code
        == 401
    )

    client.post(
        "/register",
        json={"username": "guard_user", "email": "guard@example.com", "password": old_pwd},
    )
    token = client.post("/login", json={"username": "guard_user", "password": old_pwd}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Wrong current password -> 401
    assert (
        client.post(
            "/change-password",
            headers=headers,
            json={"current_password": "WrongOld!999", "new_password": "NewStrong!456"},
        ).status_code
        == 401
    )

    # Empty current password -> 422
    assert (
        client.post(
            "/change-password",
            headers=headers,
            json={"current_password": "   ", "new_password": "NewStrong!456"},
        ).status_code
        == 422
    )

    # Weak new password -> 422
    assert (
        client.post(
            "/change-password",
            headers=headers,
            json={"current_password": old_pwd, "new_password": "weak"},
        ).status_code
        == 422
    )

    # Reusing identical password -> 422
    assert (
        client.post(
            "/change-password",
            headers=headers,
            json={"current_password": old_pwd, "new_password": old_pwd},
        ).status_code
        == 422
    )
