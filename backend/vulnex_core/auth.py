"""Authentication + role checks as FastAPI dependencies."""
import time
from typing import Callable

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import db, security

ROLES = ("admin", "user", "collector", "guest", "demo")
_bearer = HTTPBearer(auto_error=False)
_fails: dict[str, tuple[int, float]] = {}   # username -> (failures, locked_until)


def check_login_allowed(username: str) -> None:
    fails, until = _fails.get(username, (0, 0.0))
    if until > time.time():
        raise HTTPException(429, "Too many failed logins; try again shortly")


def record_login(username: str, ok: bool) -> None:
    if ok:
        _fails.pop(username, None)
        return
    fails, _ = _fails.get(username, (0, 0.0))
    fails += 1
    _fails[username] = (fails, time.time() + 60 if fails >= 5 else 0.0)


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    if creds is None:
        raise HTTPException(401, "Missing bearer token")
    try:
        claims = security.decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")
    with db.read() as c:   # re-load: deleted/demoted users lose access immediately
        row = c.execute("SELECT id, username, role FROM users WHERE id=?", (int(claims["sub"]),)).fetchone()
    if not row:
        raise HTTPException(401, "Unknown user")
    return dict(row)


def require_roles(*roles: str) -> Callable:
    def dep(user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            raise HTTPException(403, f"Requires role: {', '.join(roles)}")
        return user
    return dep
