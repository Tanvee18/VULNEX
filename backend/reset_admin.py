"""Compatibility entry point for the audited administrator password reset."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts.reset_admin_password import main


if __name__ == "__main__":
    raise SystemExit(main())
