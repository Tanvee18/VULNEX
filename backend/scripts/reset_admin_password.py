"""Reset an existing VULNEX administrator password from the local machine."""
import argparse
import getpass
import sqlite3
import sys
from pathlib import Path

# Direct execution puts backend/scripts on sys.path, so add the package root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnex_core import audit, auth, config, db, security

_COMMON_PASSWORDS = {
    "password", "admin", "root", "test", "guest", "demo", "default", "guest123",
    "password123", "123456", "qwerty", "abc123", "monkey", "letmein", "welcome",
    "shadow", "sunshine", "trustno1", "iloveyou", "princess", "football", "charlie",
    "donald", "access", "hello", "charlie2", "nicolash",
}


def _valid_password(password: str) -> bool:
    lowered = password.lower()
    return len(password) >= 12 and not any(
        common in lowered or lowered.startswith(common) for common in _COMMON_PASSWORDS
    )


def reset_admin_password(username: str, new_password: str, actor: str = "local-admin") -> dict:
    """Reset exactly one existing admin, revoke its tokens, clear its user bucket, and audit."""
    if not _valid_password(new_password):
        raise ValueError("Password must be 12+ characters and not match the common-password denylist")
    username_key = auth.normalize_username(username)
    password_hash = security.hash_password(new_password)

    with db.tx() as conn:
        admins = conn.execute(
            "SELECT id, username, token_version FROM users WHERE username_norm=? AND role='admin'",
            (username_key,),
        ).fetchall()
        if len(admins) != 1:
            raise ValueError("No unique administrator account matches that username")
        admin = admins[0]
        conn.execute(
            "UPDATE users SET pw_hash=?, token_version=token_version+1 WHERE id=?",
            (password_hash, admin["id"]),
        )
        cleared = conn.execute(
            "DELETE FROM login_throttle WHERE username=? AND ip='*'", (username_key,)
        ).rowcount
        audit.append(actor, "user.password_reset", {
            "username": username_key,
            "old_token_version": admin["token_version"],
            "new_token_version": admin["token_version"] + 1,
            "username_throttle_cleared": bool(cleared),
        }, conn)
    return {"username": admin["username"], "username_throttle_cleared": bool(cleared)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("username", nargs="?", help="existing administrator username; prompted if omitted")
    args = parser.parse_args()

    print("VULNEX local administrator password reset")
    print(f"Using database: {config.DEFAULT_DB}")
    try:
        db.init()
        with db.read() as conn:
            admins = conn.execute(
                "SELECT username FROM users WHERE role='admin' ORDER BY id"
            ).fetchall()
    except sqlite3.Error as exc:
        print(f"Database initialization failed: {exc}", file=sys.stderr)
        return 1

    if not admins:
        print("No administrator account exists in this database. No password was changed.", file=sys.stderr)
        return 1

    print("Administrator accounts in this database: " + ", ".join(row["username"] for row in admins))
    username = args.username or input("Administrator username to reset: ").strip()
    username_key = auth.normalize_username(username)
    if not any(auth.normalize_username(row["username"]) == username_key for row in admins):
        print("That username is not an administrator in this database. No password was changed.", file=sys.stderr)
        return 1

    password = getpass.getpass("New password (12+ characters): ")
    confirmation = getpass.getpass("Confirm new password: ")
    if password != confirmation:
        print("Passwords do not match. No password was changed.", file=sys.stderr)
        return 2
    if not _valid_password(password):
        print("Password must be 12+ characters and not match the common-password denylist.", file=sys.stderr)
        return 2

    try:
        result = reset_admin_password(username, password, f"local-admin:{getpass.getuser()}")
    except (ValueError, sqlite3.Error) as exc:
        print(f"Password reset failed: {exc}", file=sys.stderr)
        return 1

    print(f"Password reset for administrator {result['username']!r}.")
    print("Existing access and extension tokens were revoked; the password reset was added to the audit log.")
    print(f"Administrator throttle bucket cleared: {result['username_throttle_cleared']}")
    print("If login still returns 429, use recover_login_lockout.py for the backend-seen client IP.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
