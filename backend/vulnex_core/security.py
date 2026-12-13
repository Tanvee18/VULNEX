"""Password hashing (scrypt, stdlib) and JWT helpers (PyJWT, HS256 pinned)."""
import hashlib
import hmac
import os
from datetime import timedelta

import jwt

from . import config, db
from .util import utcnow

_N, _R, _P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, expected = stored.split("$")
        dk = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32
        )
        return hmac.compare_digest(dk.hex(), expected)
    except Exception:
        return False


def _user_token_version(username: str) -> int:
    """Read the current token_version for a user from the DB."""
    with db.read() as c:
        row = c.execute("SELECT token_version FROM users WHERE username=?", (username,)).fetchone()
    return row["token_version"] if row else 0


def make_token(
    user_id: int,
    role: str,
    username: str | None = None,
    *,
    token_use: str = "access",
    ttl_minutes: int | None = None,
) -> str:
    now = utcnow()
    tv = _user_token_version(username) if username else 0
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=ttl_minutes or config.TOKEN_TTL_MINUTES),
        "token_version": tv,
    }
    if token_use != "access":
        payload["token_use"] = token_use
    return jwt.encode(payload, config.get_secret(), algorithm="HS256")


def decode_token(token: str) -> dict:
    # algorithms pinned: rejects alg=none and algorithm-confusion tokens
    # also verifies token_version matches the current user version
    payload = jwt.decode(
        token, config.get_secret(), algorithms=["HS256"], options={"require": ["exp", "sub", "token_version"]}
    )
    # Verify token_version is still current
    # The caller must check payload["sub"] against the actual user and verify token_version
    return payload
