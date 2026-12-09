import getpass
import sys
import sqlite3
from pathlib import Path

import vulnex_core.db as db
import vulnex_core.security as security
import vulnex_core.config as config
import vulnex_core.audit as audit


# --- Configuration ---
ADMIN_USERNAME = "tanvee18"


def reset_admin_password() -> None:
    print("=" * 60)
    print("VULNEX Secure Admin Password Reset CLI")
    print("=" * 60)
    print(f"Using database: {config.DEFAULT_DB}")

    # 1. Prompt for new password safely
    try:
        print("Enter NEW secure password (must be 12+ chars and NOT on common denylist):")
        new_password = getpass.getpass("Password: ")
        print("Confirm new password:")
        confirm_password = getpass.getpass("Confirm Password: ")
    except Exception as e:
        print(f"Error reading password input (Are you running this interactively?): {e}")
        sys.exit(1)

    # 2. Validation
    if new_password != confirm_password:
        print("Error: Passwords do not match.")
        sys.exit(1)
    if len(new_password) < 12:
        print("Error: Password must be at least 12 characters long.")
        sys.exit(1)

    # Check against common password denylist (from router.py)
    common_passwords = {
        "password", "admin", "root", "test", "guest", "demo", "default", "guest123",
        "password123", "123456", "qwerty", "abc123", "monkey", "letmein", "welcome",
        "shadow", "sunshine", "trustno1", "iloveyou", "princess", "football", "charlie",
        "donald", "access", "hello", "charlie2", "nicolash"
    }
    new_password_lower = new_password.lower()
    if any(new_password_lower.startswith(c) or c in new_password_lower for c in common_passwords):
        print("Error: Password is on the common-password denylist.")
        sys.exit(1)

    # 3. Initialize database using shared configuration
    db.init()

    # 4. Find admin user
    with db.read() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, role, token_version FROM users WHERE username=?", (ADMIN_USERNAME,))
        admin_row = cursor.fetchone()

    if not admin_row:
        print(f"Error: Administrator user '{ADMIN_USERNAME}' does not exist in the database.")
        sys.exit(1)

    print(f"Found admin user: {admin_row['username']} (id={admin_row['id']}, token_version={admin_row['token_version']})")

    # 5. Reset password and increment token_version
    try:
        new_pw_hash = security.hash_password(new_password)

        with db.tx() as conn:
            cursor = conn.cursor()

            # Get current token_version
            cursor.execute("SELECT token_version FROM users WHERE username=?", (ADMIN_USERNAME,))
            current_version = cursor.fetchone()["token_version"]

            # Update user and increment token_version
            cursor.execute(
                "UPDATE users SET pw_hash=?, token_version=token_version + 1 WHERE username=?",
                (new_pw_hash, ADMIN_USERNAME)
            )

            # Audit log entry
            audit.append(ADMIN_USERNAME, "user.password_reset", {"old_version": current_version, "new_version": current_version + 1}, conn)

        print("✅ SUCCESS: Admin password hash updated and token version incremented.")

    except sqlite3.Error as e:
        print(f"❌ ERROR: Database transaction failed: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"❌ UNEXPECTED ERROR: {e}")
        sys.exit(1)


if __name__ == "__main__":
    reset_admin_password()