"""Mountable API (prefix /api/v2). Existing /api/* routes are untouched."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import audit, auth, authorization, control, db, findings, jobs, redteam, security, traffic
from .authorization import Scope
from .checks import CHECKS
from .tool_adapters import tool_inventory

router = APIRouter(prefix="/api/v2", tags=["vulnex-core"])
ADMIN = Depends(auth.require_roles("admin"))
OPERATOR = Depends(auth.require_roles("admin", "user", "collector"))
ANY_USER = Depends(auth.current_user)


# ---------- models ----------
class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=10, max_length=256)


class NewUser(Credentials):
    role: str = "user"


class AuthzCreate(BaseModel):
    domain: str
    scope: Scope | None = None
    allowed_classes: list[str] = ["passive", "safe-active"]
    rate_limit_rps: float = 2.0
    valid_days: int = Field(30, ge=1, le=90)
    lab_mode: bool = False


class VerifyBody(BaseModel):
    method: str = "dns_txt"        # dns_txt | well_known


class JobCreate(BaseModel):
    authorization_id: int
    target_url: str
    checks: list[str] | None = None


class KillBody(BaseModel):
    engaged: bool


class RepeaterBody(BaseModel):
    method: str = Field("GET", max_length=10)
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict)


def _guard(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except (jobs.JobError, ValueError) as exc:
        raise HTTPException(400, str(exc))


# ---------- auth ----------
@router.post("/auth/bootstrap")
def bootstrap(body: Credentials):
    """Creates the first admin. Only works while the users table is empty."""
    with db.tx() as c:
        if c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] > 0:
            raise HTTPException(409, "Already bootstrapped")
        c.execute("INSERT INTO users(username,pw_hash,role,created_at) VALUES (?,?,?,datetime('now'))",
                  (body.username, security.hash_password(body.password), "admin"))
        audit.append(body.username, "user.bootstrap_admin", {}, c)
    return {"ok": True}


@router.post("/auth/login")
def login(body: Credentials):
    auth.check_login_allowed(body.username)
    with db.read() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
    ok = bool(row) and security.verify_password(body.password, row["pw_hash"])
    auth.record_login(body.username, ok)
    audit.append(body.username, "auth.login" if ok else "auth.login_failed", {})
    if not ok:
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": security.make_token(row["id"], row["role"]), "token_type": "bearer", "role": row["role"]}


@router.get("/auth/me")
def me(user: dict = ANY_USER):
    return user


@router.post("/auth/users")
def create_user(body: NewUser, admin: dict = ADMIN):
    if body.role not in auth.ROLES:
        raise HTTPException(400, f"role must be one of {auth.ROLES}")
    try:
        with db.tx() as c:
            c.execute("INSERT INTO users(username,pw_hash,role,created_at) VALUES (?,?,?,datetime('now'))",
                      (body.username, security.hash_password(body.password), body.role))
            audit.append(admin["username"], "user.create", {"username": body.username, "role": body.role}, c)
    except Exception:
        raise HTTPException(409, "Username already exists")
    return {"ok": True}


# ---------- authorizations ----------
@router.post("/authorizations")
def create_authorization(body: AuthzCreate, user: dict = OPERATOR):
    rec, instructions = _guard(authorization.create, user, body.domain, body.scope, body.allowed_classes,
                               body.rate_limit_rps, body.valid_days, body.lab_mode)
    out = rec.model_dump()
    out.pop("token")
    return {"authorization": out, "verification": None if rec.status == "verified" else instructions}


@router.get("/authorizations")
def list_authorizations(user: dict = ANY_USER):
    return authorization.list_for(user)


@router.post("/authorizations/{auth_id}/verify")
def verify_authorization(auth_id: int, body: VerifyBody, user: dict = OPERATOR):
    rec = authorization.load(auth_id)
    if not rec or (user["role"] != "admin" and rec.requested_by != user["id"]):
        raise HTTPException(404, "authorization not found")
    if rec.status != "pending":
        raise HTTPException(400, f"authorization is {rec.status}")
    ok = _guard(authorization.verify_ownership, rec, body.method)
    audit.append(user["username"], "authorization.verify_attempt", {"id": auth_id, "method": body.method, "ok": ok})
    if not ok:
        raise HTTPException(422, "Ownership proof not found. Publish the DNS TXT record or well-known file and retry.")
    authorization.mark_verified(auth_id, body.method, user["username"])
    return {"verified": True, "method": body.method}


@router.post("/authorizations/{auth_id}/revoke")
def revoke_authorization(auth_id: int, user: dict = OPERATOR):
    rec = authorization.load(auth_id)
    if not rec or (user["role"] != "admin" and rec.requested_by != user["id"]):
        raise HTTPException(404, "authorization not found")
    authorization.revoke(auth_id, user["username"])
    return {"revoked": True}


# ---------- jobs ----------
@router.get("/checks")
def list_checks(user: dict = ANY_USER):
    return [{"id": c.id, "title": c.title, "impact": c.impact, "est_requests": c.est_requests} for c in CHECKS.values()]


@router.get("/tools")
def list_tools(user: dict = ANY_USER):
    return tool_inventory()


@router.post("/jobs")
def create_job(body: JobCreate, user: dict = OPERATOR):
    return _guard(jobs.create_job, user, body.authorization_id, body.target_url, body.checks)


@router.get("/jobs")
def list_jobs(user: dict = ANY_USER):
    return jobs.list_jobs(user)


@router.get("/jobs/{job_id}")
def get_job(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return job


@router.post("/jobs/{job_id}/approve")
def approve_job(job_id: int, user: dict = OPERATOR):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return _guard(jobs.approve, job_id, user)


@router.post("/jobs/{job_id}/start")
def start_job(job_id: int, user: dict = OPERATOR):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    if job["state"] != "approved":
        raise HTTPException(400, f"job is {job['state']}; it must be approved first")
    queued = _guard(jobs.enqueue, job_id, user)
    return {"started": True, "queued": True, "job": queued}


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: int, user: dict = OPERATOR):
    return _guard(jobs.cancel, job_id, user)


@router.post("/jobs/{job_id}/pause")
def pause_job(job_id: int, user: dict = OPERATOR):
    return _guard(jobs.set_paused, job_id, user, True)


@router.post("/jobs/{job_id}/resume")
def resume_job(job_id: int, user: dict = OPERATOR):
    return _guard(jobs.set_paused, job_id, user, False)


@router.get("/jobs/{job_id}/traffic")
def job_traffic(job_id: int, method: str | None = None, status: int | None = None,
                q: str | None = None, limit: int = 100, offset: int = 0, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    if method and method.upper() not in ("GET", "HEAD", "OPTIONS"):
        raise HTTPException(400, "method filter must be GET, HEAD, or OPTIONS")
    if status is not None and not 100 <= status <= 599:
        raise HTTPException(400, "status must be between 100 and 599")
    return traffic.list_records(job_id, method=method, status=status, query=q, limit=limit, offset=offset)


@router.get("/jobs/{job_id}/traffic/har")
def job_traffic_har(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return traffic.har_export(job_id)


@router.get("/jobs/{job_id}/traffic/{record_id}/curl")
def job_traffic_curl(job_id: int, record_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    row = traffic.get_record(job_id, record_id)
    if not row:
        raise HTTPException(404, "traffic record not found")
    return {"curl": traffic.curl_command(row)}


@router.get("/jobs/{job_id}/traffic/diff")
def job_traffic_diff(job_id: int, first_id: int, second_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return _guard(traffic.response_diff, job_id, first_id, second_id)


@router.get("/jobs/{job_id}/sitemap")
def job_sitemap(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return {"items": traffic.site_map(job_id)}


@router.get("/jobs/{job_id}/technologies")
def job_technologies(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return {"items": traffic.technologies(job_id)}


@router.get("/jobs/{job_id}/drift")
def job_drift(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return _guard(traffic.drift, job_id, job["authorization_id"])


@router.post("/jobs/{job_id}/repeater")
def repeater(job_id: int, body: RepeaterBody, user: dict = OPERATOR):
    return _guard(jobs.repeater, job_id, user, body.method, body.url, body.headers)


@router.get("/jobs/{job_id}/findings")
def job_findings(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    with db.read() as c:
        rows = c.execute("SELECT * FROM findings WHERE job_id=? ORDER BY id", (job_id,)).fetchall()
        output = []
        rec = authorization.load(job["authorization_id"])
        for row in rows:
            item = dict(row)
            item["priority"] = findings.priority_details(row, lab_mode=bool(rec.lab_mode) if rec else False)
            item["evidence_ids"] = [r["evidence_id"] for r in c.execute(
                "SELECT evidence_id FROM finding_evidence WHERE finding_id=? ORDER BY attached_at", (row["id"],)
            ).fetchall()]
            if not item["evidence_ids"]:
                item["evidence_ids"] = [row["evidence_id"]]
            output.append(item)
    return output


@router.get("/jobs/{job_id}/report")
def job_report(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    return {"generated_at": datetime.now(timezone.utc).isoformat(),
            "assessment": job, "coverage": job["coverage_summary"],
            "findings": job_findings(job_id, user)}


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, user: dict = ANY_USER):
    with db.read() as c:
        row = c.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row:
        raise HTTPException(404, "evidence not found")
    job = _guard(jobs.get_job, row["job_id"])
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "evidence not found")
    d = dict(row)
    d["replay"] = findings.curl_replay(row)
    return d


@router.get("/stats")
def stats(user: dict = ANY_USER):
    """Real, record-driven numbers to replace the hardcoded dashboard metrics."""
    return findings.stats()


# ---------- governance ----------
@router.get("/audit")
def audit_list(limit: int = 100, offset: int = 0, admin: dict = ADMIN):
    return audit.list_entries(min(limit, 500), offset)


@router.get("/audit/verify")
def audit_verify(admin: dict = ADMIN):
    return audit.verify_chain()


@router.post("/guardrails/selftest")
def guardrail_selftest(admin: dict = ADMIN):
    result = redteam.run_selftest()
    audit.append(admin["username"], "guardrails.selftest", {"score": result["score"]})
    return result


@router.post("/killswitch")
def killswitch(body: KillBody, admin: dict = ADMIN):
    control.KILL.set() if body.engaged else control.KILL.clear()
    audit.append(admin["username"], "killswitch", {"engaged": body.engaged})
    return {"engaged": control.KILL.is_set()}
