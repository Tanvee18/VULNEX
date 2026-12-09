"""Test JWT secret enforcement for VULNEX_ENV=production."""
import os
import pytest

from vulnex_core import config


def test_jwt_secret_production_require_env():
    """In VULNEX_ENV=production, get_secret() must return a value from the env var.
    If the env var is absent, it must raise an error (not auto-generate a secret).
    """
    # Save original env
    original_env = os.environ.pop("VULNEX_ENV", None)
    try:
        os.environ["VULNEX_ENV"] = "production"
        # Without VULNEX_SECRET env var, get_secret() should raise
        with pytest.raises(RuntimeError, match="VULNEX_SECRET must be set when VULNEX_ENV=production"):
            config.get_secret()
    finally:
        # Restore original env
        if original_env is not None:
            os.environ["VULNEX_ENV"] = original_env
        elif "VULNEX_ENV" in os.environ:
            del os.environ["VULNEX_ENV"]


def test_jwt_secret_production_min_length():
    """In VULNEX_ENV=production, VULNEX_SECRET must be at least 32 characters."""
    original_env = os.environ.pop("VULNEX_ENV", None)
    try:
        os.environ["VULNEX_ENV"] = "production"
        # Short secret should raise
        os.environ["VULNEX_SECRET"] = "short"
        with pytest.raises(RuntimeError, match="at least 32 characters"):
            config.get_secret()
    finally:
        if original_env is not None:
            os.environ["VULNEX_ENV"] = original_env
        elif "VULNEX_ENV" in os.environ:
            del os.environ["VULNEX_ENV"]
        # Also clean up the secret env var
        if "VULNEX_SECRET" in os.environ:
            del os.environ["VULNEX_SECRET"]


def test_jwt_secret_production_with_valid_secret():
    """In VULNEX_ENV=production, a valid VULNEX_SECRET >= 32 chars should be accepted."""
    original_env = os.environ.pop("VULNEX_ENV", None)
    try:
        os.environ["VULNEX_ENV"] = "production"
        os.environ["VULNEX_SECRET"] = "a" * 48  # 48 chars, well over 32
        secret = config.get_secret()
        assert len(secret) >= 32
    finally:
        if original_env is not None:
            os.environ["VULNEX_ENV"] = original_env
        elif "VULNEX_ENV" in os.environ:
            del os.environ["VULNEX_ENV"]
        if "VULNEX_SECRET" in os.environ:
            del os.environ["VULNEX_SECRET"]


def test_jwt_secret_dev_mode_auto_generates():
    """In dev mode, get_secret() should auto-generate if no env var or file exists."""
    original_env = os.environ.pop("VULNEX_ENV", None)
    try:
        # Ensure no VULNEX_SECRET env var
        if "VULNEX_SECRET" in os.environ:
            del os.environ["VULNEX_SECRET"]
        secret = config.get_secret()
        assert len(secret) >= 32  # Should be 64 (token_hex(32))
    finally:
        if original_env is not None:
            os.environ["VULNEX_ENV"] = original_env
        elif "VULNEX_ENV" in os.environ:
            del os.environ["VULNEX_ENV"]
        if "VULNEX_SECRET" in os.environ:
            del os.environ["VULNEX_SECRET"]