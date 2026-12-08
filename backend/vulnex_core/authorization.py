"""Authorization records: scope, ownership verification, expiry, allowed test classes."""
import hmac
import ipaddress
import json
import secrets
from datetime import timedelta
from typing import Callable

from pydantic import BaseModel, Field, field_validator

from . import config, db, netguard
from .util import iso, parse_iso, utcnow

IMPACT_ORDER = {"passive": 0, "safe-active": 1, "intrusive": 2}


class Schedule(BaseModel):
    weekdays: list[int] = [0, 1, 2, 3, 4, 5, 6]     # Monday=0, UTC
    start: str = "00:00"
    end: str = "23:59"

    @field_validator("weekdays")
    @classmethod
    def _wd(cls, v):
        if not v or any(d < 0 or d > 6 for d in v):
            raise ValueError("weekdays must be 0-6")
        return v


class Scope(BaseModel):
    domains: list[str] = []          # exact host, or "*.example.com" (subdomains only)
    cidrs: list[str] = []            # IP literals / lab networks
    ports: list[int] = Field(default_factory=lambda: [80, 443], min_length=1, max_length=config.MAX_SCOPED_PORTS)
    excluded_paths: list[str] = []   # e.g. ["/payments"]
    schedule: Schedule | None = None

    @field_validator("domains")
    @classmethod
    def _domains(cls, v):
        out = []
        for d in v:
            wild = d.startswith("*.")
            host = netguard.normalize_host(d[2:] if wild else d)
            out.append(("*." if wild else "") + host)
        return out

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, v):
        return [str(ipaddress.ip_network(c, strict=False)) for c in v]

    @field_validator("ports")
    @classmethod
    def _ports(cls, v):
        if not v or len(v) > config.MAX_SCOPED_PORTS or any(p < 1 or p > 65535 for p in v):
            raise ValueError("bad port")
        return list(dict.fromkeys(v))

    @field_validator("excluded_paths")
    @classmethod
    def _paths(cls, v):
        return ["/" + p.strip().strip("/").lower() for p in v if p.strip().strip("/")]


class AuthRecord(BaseModel):
    id: int = 0
    domain: str
    requested_by: int = 0
    token: str = ""
    status: str = "pending"
    method: str | None = None
    verified_at: str | None = None
    expires_at: str
    scope: Scope
    allowed_classes: list[str] = ["passive", "safe-active"]
    rate_limit_rps: float = 2.0
    lab_mode: bool = False

    def inactive_reason(self, now=None) -> str | None:
        now = now or utcnow()
        if self.status == "revoked":
            return "auth_revoked"
        if self.status != "verified":
            return "auth_unverified"
        if parse_iso(self.expires_at) <= now:
            return "auth_expired"
        return None


def host_in_domains(host: str, domains: list[str]) -> bool:
    for d in domains:
        if d.startswith("*."):
            if host.endswith(d[1:]) and host != d[2:]:
                return True
        elif host == d:
            return True
    return False


def is_lab_host(host: str) -> bool:
    ip = netguard.parse_ip(host)
    if ip is not None:
        return netguard.classify_ip(ip) in ("loopback", "private")
    return host == "localhost"


def build_scope(domain: str, scope: Scope | None, lab: bool) -> Scope:
    """Server-side scope hardening: scope can only cover the verified domain and its subdomains."""
    domain = netguard.normalize_host(domain)
    scope = scope or Scope()
    ip = netguard.parse_ip(domain)
    if not scope.domains:
        scope.domains = [domain]
    for d in scope.domains:
        base = d[2:] if d.startswith("*.") else d
        if not (base == domain or base.endswith("." + domain)):
            raise ValueError(f"scope entry '{d}' is not within the authorized domain '{domain}'")
    if ip is not None and not scope.cidrs:
        scope.cidrs = [f"{ip}/{32 if ip.version == 4 else 128}"]
    if lab:
        if not is_lab_host(domain):
            raise ValueError("lab_mode is only allowed for localhost / loopback / private hosts")
        if domain == "localhost" and not scope.cidrs:
            scope.cidrs = ["127.0.0.0/8", "::1/128"]
    return scope


def _row_to_record(row) -> AuthRecord:
    return AuthRecord(
        id=row["id"], domain=row["domain"], requested_by=row["requested_by"], token=row["token"],
        status=row["status"], method=row["method"], verified_at=row["verified_at"],
        expires_at=row["expires_at"], scope=Scope(**json.loads(row["scope_json"])),
        allowed_classes=json.loads(row["allowed_classes_json"]),
        rate_limit_rps=row["rate_limit_rps"], lab_mode=bool(row["lab_mode"]),
    )


def load(auth_id: int) -> AuthRecord | None:
    with db.read() as c:
        row = c.execute("SELECT * FROM authorizations WHERE id=?", (auth_id,)).fetchone()
    return _row_to_record(row) if row else None


def list_for(user: dict) -> list[dict]:
    with db.read() as c:
        if user["role"] == "admin":
            rows = c.execute("SELECT * FROM authorizations ORDER BY id DESC").fetchall()
        else:
            rows = c.execute("SELECT * FROM authorizations WHERE requested_by=? ORDER BY id DESC",
                             (user["id"],)).fetchall()
    out = []
    for r in rows:
        rec = _row_to_record(r).model_dump()
        rec.pop("token")      # the proof token is only shown at creation / to the owner
        out.append(rec)
    return out


def verification_instructions(domain: str, token: str) -> dict:
    return {
        "dns_txt": {"name": f"_vulnex.{domain}", "type": "TXT", "value": f"vulnex-verify={token}"},
        "well_known": {"url": f"https://{domain}/.well-known/vulnex-verify.txt", "content": token},
    }


def default_txt_resolver(name: str) -> list[str]:
    import dns.resolver  # dnspython
    answers = dns.resolver.resolve(name, "TXT", lifetime=5)
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]


def verify_ownership(rec: AuthRecord, method: str,
                     txt_resolver: Callable[[str], list[str]] | None = None,
                     fetcher: Callable[[str], str | None] | None = None) -> bool:
    expected = f"vulnex-verify={rec.token}"
    if method == "dns_txt":
        txt_resolver = txt_resolver or default_txt_resolver
        for name in (f"_vulnex.{rec.domain}", rec.domain):
            try:
                if any(hmac.compare_digest(t.strip().strip('"'), expected) for t in txt_resolver(name)):
                    return True
            except Exception:
                continue
        return False
    if method == "well_known":
        fetcher = fetcher or netguard.fetch_public_text
        for scheme in ("https", "http"):
            try:
                body = fetcher(f"{scheme}://{rec.domain}/.well-known/vulnex-verify.txt")
            except Exception:
                body = None
            if body is not None and hmac.compare_digest(body.strip(), rec.token):
                return True
        return False
    raise ValueError("unknown verification method")


def create(user: dict, domain: str, scope: Scope | None, allowed_classes: list[str],
           rate_limit_rps: float, valid_days: int, lab_mode: bool) -> tuple[AuthRecord, dict]:
    from . import audit
    domain = netguard.normalize_host(domain)
    if any(c not in IMPACT_ORDER for c in allowed_classes):
        raise ValueError("allowed_classes must be among passive, safe-active, intrusive")
    if not 0 < rate_limit_rps <= config.MAX_RPS:
        raise ValueError(f"rate_limit_rps must be in (0, {config.MAX_RPS}]")
    if lab_mode and user["role"] != "admin":
        raise PermissionError("lab_mode requires an admin")
    scope = build_scope(domain, scope, lab_mode)
    token = secrets.token_urlsafe(24)
    now = utcnow()
    status, method, verified_at = "pending", None, None
    if lab_mode:
        status, method, verified_at = "verified", "lab_attestation", iso(now)
    with db.tx() as c:
        cur = c.execute(
            "INSERT INTO authorizations(domain,requested_by,token,status,method,verified_at,expires_at,"
            "scope_json,allowed_classes_json,rate_limit_rps,lab_mode,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (domain, user["id"], token, status, method, verified_at,
             iso(now + timedelta(days=valid_days)), scope.model_dump_json(),
             json.dumps(allowed_classes), rate_limit_rps, int(lab_mode), iso(now)),
        )
        auth_id = cur.lastrowid
        audit.append(user["username"], "authorization.create",
                     {"id": auth_id, "domain": domain, "lab_mode": lab_mode,
                      "scope": scope.model_dump(), "classes": allowed_classes}, c)
        if lab_mode:
            audit.append(user["username"], "authorization.lab_attested", {"id": auth_id}, c)
    return load(auth_id), verification_instructions(domain, token)


def mark_verified(auth_id: int, method: str, actor: str) -> None:
    from . import audit
    with db.tx() as c:
        c.execute("UPDATE authorizations SET status='verified', method=?, verified_at=? WHERE id=? AND status='pending'",
                  (method, iso(), auth_id))
        audit.append(actor, "authorization.verified", {"id": auth_id, "method": method}, c)


def revoke(auth_id: int, actor: str) -> None:
    from . import audit
    with db.tx() as c:
        c.execute("UPDATE authorizations SET status='revoked', revoked_at=? WHERE id=?", (iso(), auth_id))
        audit.append(actor, "authorization.revoke", {"id": auth_id}, c)
