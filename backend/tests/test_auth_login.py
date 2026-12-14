from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from vulnex_core import audit, auth, db, init_core, router, security

PASSWORD = "correct-horse-battery"


@pytest.fixture
def client(tmp_path):
    init_core(tmp_path / "auth-test.sqlite")
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def create_admin(client, username="Admin"):
    response = client.post("/api/v2/auth/bootstrap", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text


def throttle_row(username, ip):
    with db.read() as conn:
        return conn.execute(
            "SELECT failures, locked_until FROM login_throttle WHERE username=? AND ip=?", (username, ip)
        ).fetchone()


def test_successful_admin_login_is_case_and_whitespace_normalized_and_clears_buckets(client):
    create_admin(client)
    for _ in range(4):
        auth.record_login(" ADMIN ", False, "127.0.0.1")

    app = FastAPI()

    @app.middleware("http")
    async def use_local_client_ip(request, call_next):
        request.scope["client"] = ("127.0.0.1", 49152)
        return await call_next(request)

    app.include_router(router)
    local_client = TestClient(app)
    response = local_client.post("/api/v2/auth/login", json={"username": "  ADMIN ", "password": PASSWORD})

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert throttle_row("admin", "*") is None
    assert throttle_row("*", "127.0.0.1") is None


def test_existing_short_password_can_be_verified_but_new_passwords_stay_strong(client):
    rejected_bootstrap = client.post("/api/v2/auth/bootstrap", json={
        "username": "legacy-admin", "password": "old-pass",
    })
    assert rejected_bootstrap.status_code == 422

    with db.tx() as conn:
        conn.execute(
            "INSERT INTO users(username,username_norm,pw_hash,role,created_at) VALUES (?,?,?,?,datetime('now'))",
            ("legacy-admin", "legacy-admin", security.hash_password("old-pass"), "admin"),
        )

    login = client.post("/api/v2/auth/login", json={
        "username": "legacy-admin", "password": "old-pass",
    })
    assert login.status_code == 200
    assert login.json()["token_type"] == "bearer"


def test_admin_created_accounts_are_persisted_and_listing_never_returns_hashes(client):
    create_admin(client)
    token = client.post("/api/v2/auth/login", json={"username": "admin", "password": PASSWORD}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    created = client.post("/api/v2/auth/users", headers=headers, json={
        "username": "Analyst.One", "password": "Blue-River-Secure-2026!", "role": "user",
    })
    listed = client.get("/api/v2/auth/users", headers=headers)

    assert created.status_code == 200
    assert listed.status_code == 200
    assert {"id", "username", "role", "created_at"}.issubset(listed.json()[1])
    assert listed.json()[1]["username"] == "analyst.one"
    assert "pw_hash" not in listed.text
    with db.read() as conn:
        row = conn.execute("SELECT pw_hash FROM users WHERE username_norm='analyst.one'").fetchone()
    assert row is not None and security.verify_password("Blue-River-Secure-2026!", row["pw_hash"])


def test_password_change_persists_hash_and_revokes_existing_session(client):
    create_admin(client)
    token = client.post("/api/v2/auth/login", json={"username": "admin", "password": PASSWORD}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    changed = client.post("/api/v2/auth/change-password", headers=headers, json={
        "current_password": PASSWORD,
        "new_password": "New-Blue-River-Secure-2026!",
    })

    assert changed.status_code == 200
    assert changed.json() == {"ok": True, "session_revoked": True}
    assert client.get("/api/v2/auth/me", headers=headers).status_code == 401
    assert client.post("/api/v2/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 401
    new_login = client.post("/api/v2/auth/login", json={
        "username": "admin", "password": "New-Blue-River-Secure-2026!",
    })
    assert new_login.status_code == 200
    with db.read() as conn:
        row = conn.execute("SELECT pw_hash FROM users WHERE username_norm='admin'").fetchone()
        event = conn.execute("SELECT detail_json FROM audit_log WHERE action='user.password_changed'").fetchone()
    assert security.verify_password("New-Blue-River-Secure-2026!", row["pw_hash"])
    assert "New-Blue-River-Secure-2026!" not in event["detail_json"]


def test_password_change_requires_correct_current_password(client):
    create_admin(client)
    token = client.post("/api/v2/auth/login", json={"username": "admin", "password": PASSWORD}).json()["access_token"]
    response = client.post("/api/v2/auth/change-password", headers={"Authorization": f"Bearer {token}"}, json={
        "current_password": "not-the-current-password",
        "new_password": "New-Blue-River-Secure-2026!",
    })
    assert response.status_code == 400
    assert client.post("/api/v2/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 200


def test_wrong_password_and_unknown_user_have_same_401_response(client):
    create_admin(client)
    valid_user = client.post("/api/v2/auth/login", json={"username": "admin", "password": "wrong-password"})
    unknown_user = client.post("/api/v2/auth/login", json={"username": "not-admin", "password": "wrong-password"})

    assert valid_user.status_code == unknown_user.status_code == 401
    assert valid_user.json() == unknown_user.json() == {"detail": "Invalid credentials"}


def test_five_failures_then_sixth_is_rate_limited_with_retry_after(client, monkeypatch):
    create_admin(client)
    monkeypatch.setattr(auth.config, "LOGIN_LOCKOUT_THRESHOLD", 5)
    monkeypatch.setattr(auth.config, "LOGIN_LOCKOUT_SECONDS", 60)
    body = {"username": "admin", "password": "wrong-password"}

    for _ in range(5):
        assert client.post("/api/v2/auth/login", json=body).status_code == 401
    locked = client.post("/api/v2/auth/login", json=body)

    assert locked.status_code == 429
    assert 1 <= int(locked.headers["Retry-After"]) <= 60
    assert locked.json() == {"detail": "Too many failed logins; try again shortly"}


def test_expired_lock_resets_old_failure_count_before_next_attempt(tmp_path, monkeypatch):
    db.configure(tmp_path / "expiry.sqlite")
    db.init()
    monkeypatch.setattr(auth.config, "LOGIN_LOCKOUT_THRESHOLD", 5)
    monkeypatch.setattr(auth.config, "LOGIN_LOCKOUT_SECONDS", 60)
    clock = [1000.0]
    monkeypatch.setattr(auth.time, "time", lambda: clock[0])
    for _ in range(5):
        auth.record_login("alice", False, "192.0.2.10")
    assert auth._check_throttle("alice", "192.0.2.10")[0] is True

    clock[0] += 61
    assert auth._check_throttle("alice", "192.0.2.10")[0] is False
    auth.record_login("alice", False, "192.0.2.10")
    assert auth._check_throttle("alice", "192.0.2.10")[0] is False
    assert throttle_row("alice", "*")["failures"] == 1
    assert throttle_row("*", "192.0.2.10")["failures"] == 1


def test_username_and_ip_buckets_are_independent_and_ip_is_canonical(tmp_path, monkeypatch):
    db.configure(tmp_path / "buckets.sqlite")
    db.init()
    monkeypatch.setattr(auth.config, "LOGIN_LOCKOUT_THRESHOLD", 5)
    for _ in range(5):
        auth.record_login("alice", False, "192.0.2.10")

    with pytest.raises(HTTPException) as user_lock:
        auth.check_login_allowed("ALICE", "192.0.2.11")
    with pytest.raises(HTTPException) as ip_lock:
        auth.check_login_allowed("bob", "192.0.2.10")
    auth.check_login_allowed("bob", "192.0.2.11")
    assert user_lock.value.status_code == ip_lock.value.status_code == 429
    assert auth.normalize_client_ip("2001:0db8::1") == "2001:db8::1"
    assert auth.normalize_client_ip("forged-forwarded-value") == "unknown"


def test_concurrent_failures_are_serialized_without_lost_updates(tmp_path, monkeypatch):
    db.configure(tmp_path / "concurrent.sqlite")
    db.init()
    monkeypatch.setattr(auth.config, "LOGIN_LOCKOUT_THRESHOLD", 5)
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(lambda _: auth.record_login("alice", False, "192.0.2.20"), range(10)))

    assert throttle_row("alice", "*")["failures"] == 10
    assert throttle_row("*", "192.0.2.20")["failures"] == 10
    assert auth._check_throttle("alice", "192.0.2.20")[0] is True


def test_throttle_persists_across_database_reinitialization(tmp_path):
    path = tmp_path / "restart.sqlite"
    db.configure(path)
    db.init()
    for _ in range(5):
        auth.record_login("alice", False, "192.0.2.30")
    db.configure(path)
    db.init()
    assert auth._check_throttle("alice", "192.0.2.30")[0] is True


def test_malformed_login_is_rejected_without_authentication(client):
    response = client.post("/api/v2/auth/login", json={"username": "admin"})
    assert response.status_code == 422


def test_local_admin_recovery_clears_only_named_buckets_and_audits(client):
    create_admin(client)
    with db.read() as conn:
        original_hash = conn.execute("SELECT pw_hash FROM users WHERE username_norm='admin'").fetchone()["pw_hash"]
    for _ in range(5):
        auth.record_login("admin", False, "127.0.0.1")

    result = auth.recover_admin_lockout("ADMIN", "127.0.0.1", "local-admin:test")

    assert result == {"username_bucket_cleared": True, "ip_bucket_cleared": True}
    assert throttle_row("admin", "*") is None
    assert throttle_row("*", "127.0.0.1") is None
    with db.read() as conn:
        row = conn.execute("SELECT pw_hash FROM users WHERE username_norm='admin'").fetchone()
        audit_event = conn.execute(
            "SELECT action FROM audit_log WHERE action='auth.login_lockout.recovered'"
        ).fetchone()
    assert row is not None and row["pw_hash"] == original_hash and audit_event is not None
    assert audit.verify_chain()["ok"]


def test_unknown_username_failures_still_lock_shared_ip_bucket(client):
    for _ in range(5):
        response = client.post("/api/v2/auth/login", json={"username": "unknown-user", "password": PASSWORD})
        assert response.status_code == 401
    response = client.post("/api/v2/auth/login", json={"username": "another-user", "password": PASSWORD})
    assert response.status_code == 429


def test_forwarded_header_does_not_change_the_throttle_ip(client):
    response = client.post(
        "/api/v2/auth/login",
        json={"username": "unknown-user", "password": PASSWORD},
        headers={"X-Forwarded-For": "198.51.100.44"},
    )
    assert response.status_code == 401
    assert throttle_row("*", "unknown")["failures"] == 1
    assert throttle_row("*", "198.51.100.44") is None


def test_existing_user_database_migrates_without_losing_accounts(tmp_path):
    path = tmp_path / "legacy-auth.sqlite"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, "
        "pw_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL)"
    )
    conn.execute("INSERT INTO users(username,pw_hash,role,created_at) VALUES ('Admin','hash','admin','now')")
    conn.commit()
    conn.close()

    db.configure(path)
    db.init()

    with db.read() as migrated:
        user = migrated.execute("SELECT username,username_norm FROM users WHERE role='admin'").fetchone()
        user_columns = {row["name"] for row in migrated.execute("PRAGMA table_info(users)")}
        throttle_indexes = {row["name"] for row in migrated.execute("PRAGMA index_list(login_throttle)")}
    assert dict(user) == {"username": "Admin", "username_norm": "admin"}
    assert "token_version" in user_columns
    assert "login_throttle_ip" in throttle_indexes
