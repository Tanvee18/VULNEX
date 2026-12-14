import sys
from pathlib import Path

import pytest

from vulnex_core import audit, auth, db, security

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from reset_admin_password import reset_admin_password


def test_reset_uses_existing_admin_name_revokes_tokens_clears_user_bucket_and_audits(tmp_path):
    db.configure(tmp_path / "password-reset.sqlite")
    db.init()
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO users(username,username_norm,pw_hash,role,created_at) VALUES(?,?,?,?,datetime('now'))",
            ("admin", "admin", security.hash_password("old-password-value"), "admin"),
        )
    for _ in range(3):
        auth.record_login("admin", False, "192.0.2.45")

    result = reset_admin_password(" ADMIN ", "S3cure-Blue-River-2026!", "local-admin:test")

    with db.read() as conn:
        user = conn.execute("SELECT pw_hash,token_version FROM users WHERE username_norm='admin'").fetchone()
        throttle = conn.execute(
            "SELECT failures FROM login_throttle WHERE username='admin' AND ip='*'"
        ).fetchone()
        event = conn.execute(
            "SELECT action FROM audit_log WHERE action='user.password_reset'"
        ).fetchone()
    assert result == {"username": "admin", "username_throttle_cleared": True}
    assert security.verify_password("S3cure-Blue-River-2026!", user["pw_hash"])
    assert user["token_version"] == 1
    assert throttle is None and event is not None
    assert audit.verify_chain()["ok"]


def test_reset_refuses_unknown_or_weak_password_without_writing(tmp_path):
    db.configure(tmp_path / "password-reset-refused.sqlite")
    db.init()
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO users(username,username_norm,pw_hash,role,created_at) VALUES(?,?,?,?,datetime('now'))",
            ("admin", "admin", security.hash_password("old-password-value"), "admin"),
        )

    with pytest.raises(ValueError, match="common-password denylist"):
        reset_admin_password("admin", "password123456")
    with pytest.raises(ValueError, match="No unique administrator"):
        reset_admin_password("tanvee18", "S3cure-Blue-River-2026!")
    with db.read() as conn:
        assert conn.execute("SELECT token_version FROM users WHERE username='admin'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0
