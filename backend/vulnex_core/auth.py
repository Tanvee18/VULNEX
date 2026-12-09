"""Authentication + role checks as FastAPI dependencies."""
import time
from typing import Callable

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import config, db, security

ROLES = ("admin", "user", "collector", "guest", "demo")
_bearer = HTTPBearer(auto_error=False)
def _throttle_fails(username: str, ip: str | None = None) -> tuple[int, float]:
    """Read the stricter of the persisted per-user and per-IP login buckets."""
    ip = ip or "unknown"
    with db.read() as c:
        rows = c.execute(
            "SELECT failures, locked_until FROM login_throttle WHERE (username=? AND ip='*') OR (username='*' AND ip=?)",
            (username, ip),
        ).fetchall()
    return max(((row["failures"], row["locked_until"]) for row in rows), default=(0, 0.0),
               key=lambda item: (item[1] > time.time(), item[1], item[0]))


def _record_throttle(username: str, ip: str | None = None, ok: bool = False) -> None:
    """Persist failures in independent username and IP buckets; successful auth clears both."""
    ip = ip or "unknown"
    buckets = ((username, "*"), ("*", ip))
    if ok:
        with db.tx() as c:
            for bucket in buckets:
                c.execute("DELETE FROM login_throttle WHERE username=? AND ip=?", bucket)
        return
    now = time.time()
    with db.tx() as c:
        for bucket in buckets:
            row = c.execute("SELECT failures, locked_until FROM login_throttle WHERE username=? AND ip=?", bucket).fetchone()
            failures = (row["failures"] if row else 0) + 1
            old_lock = row["locked_until"] if row else 0.0
            locked_until = max(old_lock, now + config.LOGIN_LOCKOUT_SECONDS) if failures >= config.LOGIN_LOCKOUT_THRESHOLD else old_lock
            c.execute("""INSERT INTO login_throttle(username,ip,failures,locked_until) VALUES(?,?,?,?)
                ON CONFLICT(username,ip) DO UPDATE SET failures=excluded.failures, locked_until=excluded.locked_until""",
                (*bucket, failures, locked_until))


def _check_throttle(username: str, ip: str | None = None) -> tuple[bool, float]:
    """Check if a username is locked out. Returns (locked, retry_after_seconds)."""
    fails, until = _throttle_fails(username, ip)
    locked = until > time.time()
    retry_after = max(0, until - time.time())
    return locked, retry_after


def check_login_allowed(username: str, ip: str | None = None) -> None:
    fails, until = _throttle_fails(username, ip)
    if until > time.time():
        raise HTTPException(429, "Too many failed logins; try again shortly")


def record_login(username: str, ok: bool, ip: str | None = None) -> None:
    _record_throttle(username, ip, ok)


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    if creds is None:
        raise HTTPException(401, "Missing bearer token")
    try:
        claims = security.decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")
    with db.read() as c:   # re-load: deleted/demoted users lose access immediately
        row = c.execute("SELECT id, username, role, token_version FROM users WHERE id=?", (int(claims["sub"]),)).fetchone()
    if not row:
        raise HTTPException(401, "Unknown user")
    if int(claims.get("token_version", -1)) != int(row["token_version"]):
        raise HTTPException(401, "Token has been revoked")
    return dict(row)


def require_roles(*roles: str) -> Callable:
    def dep(user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            raise HTTPException(403, f"Requires role: {', '.join(roles)}")
        return user
    return dep
