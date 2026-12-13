"""Authentication + role checks as FastAPI dependencies."""
import ipaddress
import math
import time
import unicodedata
from typing import Callable

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import config, db, security

ROLES = ("admin", "user", "collector", "guest", "demo")
_bearer = HTTPBearer(auto_error=False)


def normalize_username(username: str) -> str:
    """Canonical key used by account lookup and persistent username throttling."""
    return unicodedata.normalize("NFKC", username).strip().casefold()


def normalize_client_ip(client_ip: str | None) -> str:
    """Canonicalize only ASGI's socket peer address; never consume forwarded headers."""
    if not client_ip:
        return "unknown"
    try:
        return str(ipaddress.ip_address(client_ip))
    except ValueError:
        return "unknown"


def _throttle_fails(username: str, ip: str | None = None) -> tuple[int, float]:
    """Read the stricter of the persisted per-user and per-IP login buckets."""
    username = normalize_username(username)
    ip = normalize_client_ip(ip)
    with db.read() as c:
        rows = c.execute(
            "SELECT failures, locked_until FROM login_throttle WHERE (username=? AND ip='*') OR (username='*' AND ip=?)",
            (username, ip),
        ).fetchall()
    return max(((row["failures"], row["locked_until"]) for row in rows), default=(0, 0.0),
               key=lambda item: (item[1] > time.time(), item[1], item[0]))


def _record_throttle(username: str, ip: str | None = None, ok: bool = False) -> None:
    """Persist failures in independent username and IP buckets; successful auth clears both."""
    username = normalize_username(username)
    ip = normalize_client_ip(ip)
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
            old_lock = row["locked_until"] if row else 0.0
            expired_lock = bool(row and old_lock > 0 and old_lock <= now)
            failures = (0 if expired_lock else row["failures"] if row else 0) + 1
            locked_until = now + config.LOGIN_LOCKOUT_SECONDS if failures >= config.LOGIN_LOCKOUT_THRESHOLD else (0.0 if expired_lock else old_lock)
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
    retry_after = until - time.time()
    if retry_after > 0:
        raise HTTPException(
            429,
            "Too many failed logins; try again shortly",
            headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
        )


def record_login(username: str, ok: bool, ip: str | None = None) -> None:
    _record_throttle(username, ip, ok)


def recover_admin_lockout(username: str, ip: str, actor: str) -> dict:
    """Clear only the named admin/IP buckets and append an audit event transactionally."""
    username_key = normalize_username(username)
    ip_key = normalize_client_ip(ip)
    if ip_key == "unknown":
        raise ValueError("A valid client IP address is required")
    with db.tx() as conn:
        admins = conn.execute(
            "SELECT id FROM users WHERE username_norm=? AND role='admin'", (username_key,)
        ).fetchall()
        if len(admins) != 1:
            raise ValueError("The administrator account was not found or is ambiguous")
        user_deleted = conn.execute(
            "DELETE FROM login_throttle WHERE username=? AND ip='*'", (username_key,)
        ).rowcount
        ip_deleted = conn.execute(
            "DELETE FROM login_throttle WHERE username='*' AND ip=?", (ip_key,)
        ).rowcount
        from . import audit
        audit.append(actor, "auth.login_lockout.recovered", {
            "username": username_key,
            "ip": ip_key,
            "username_bucket_cleared": bool(user_deleted),
            "ip_bucket_cleared": bool(ip_deleted),
        }, conn)
    return {"username_bucket_cleared": bool(user_deleted), "ip_bucket_cleared": bool(ip_deleted)}


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    if creds is None:
        raise HTTPException(401, "Missing bearer token")
    try:
        claims = security.decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")
    if claims.get("token_use", "access") != "access":
        raise HTTPException(401, "Invalid or expired token")
    return _user_from_claims(claims)


def current_extension_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    if creds is None:
        raise HTTPException(401, "Missing bearer token")
    try:
        claims = security.decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")
    if claims.get("token_use") != "extension":
        raise HTTPException(401, "Invalid or expired token")
    user = _user_from_claims(claims)
    if user["role"] not in ("admin", "user", "collector"):
        raise HTTPException(403, "Extension access is not permitted for this role")
    return user


def _user_from_claims(claims: dict) -> dict:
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
