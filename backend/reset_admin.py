"""Local-only recovery utility for the VULNEX administrator account."""
import getpass
import sqlite3
import sys

from vulnex_core import config, db, security


def main() -> int:
    username = sys.argv[1] if len(sys.argv) > 1 else input("Admin username: ").strip()
    password = getpass.getpass("New password (12+ characters): ")
    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return 2
    db.init()
    with db.tx() as conn:
        row = conn.execute("SELECT id FROM users WHERE username=? AND role='admin'", (username,)).fetchone()
        if not row:
            print("Administrator account was not found.")
            return 1
        conn.execute("UPDATE users SET pw_hash=?, token_version=token_version+1 WHERE id=?",
                     (security.hash_password(password), row["id"]))
    print(f"Password reset for administrator '{username}'. Existing assessments were preserved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
