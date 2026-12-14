"""Local, audited recovery for a legitimately locked VULNEX administrator login."""
import argparse
import getpass
import sys

from vulnex_core import config, db
from vulnex_core.auth import normalize_username, recover_admin_lockout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", required=True, help="Administrator username to recover")
    parser.add_argument("--ip", required=True, help="Client IP address that is currently locked")
    args = parser.parse_args()

    username = normalize_username(args.username)
    print(f"Database: {config.DEFAULT_DB}")
    print(f"This clears only the administrator username bucket and the specified client IP bucket for {username!r}.")
    print("It does not change the password, remove users, or delete assessment data.")
    if input(f"Type RECOVER {username} to continue: ").strip() != f"RECOVER {username}":
        print("Recovery cancelled.")
        return 2

    try:
        db.init()
        result = recover_admin_lockout(username, args.ip, f"local-admin:{getpass.getuser()}")
    except (ValueError, OSError) as exc:
        print(f"Recovery failed: {exc}", file=sys.stderr)
        return 1
    print("Recovery recorded in the audit log.")
    print(f"Username bucket cleared: {result['username_bucket_cleared']}")
    print(f"IP bucket cleared: {result['ip_bucket_cleared']}")
    print("Retry administrator sign-in. The existing password and all project data are unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
