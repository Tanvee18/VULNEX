"""Password hashing (scrypt, stdlib) and JWT helpers (PyJWT, HS256 pinned)."""
import hashlib
import hmac
import os
from datetime import timedelta

import jwt

from . import config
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


def make_token(user_id: int, role: str) -> str:
    now = utcnow()
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=config.TOKEN_TTL_MINUTES),
    }
    return jwt.encode(payload, config.get_secret(), algorithm="HS256")


def decode_token(token: str) -> dict:
    # algorithms pinned: rejects alg=none and algorithm-confusion tokens
    return jwt.decode(
        token, config.get_secret(), algorithms=["HS256"], options={"require": ["exp", "sub"]}
    )
