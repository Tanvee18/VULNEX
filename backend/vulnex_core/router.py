"""Mountable API (prefix /api/v2). Existing /api/* routes are untouched."""
from datetime import datetime, timezone
import json
import secrets
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import analyst, audit, auth, authorization, config, control, db, findings, jobs, redteam, sarif, security, traffic, cvss
from .authorization import Scope
from .checks import CHECKS
from .tool_adapters import tool_inventory

router = APIRouter(prefix="/api/v2", tags=["vulnex-core"])
_DUMMY_PASSWORD_HASH = security.hash_password("vulnex-no-account-" + secrets.token_urlsafe(32))
ADMIN = Depends(auth.require_roles("admin"))
OPERATOR = Depends(auth.require_roles("admin", "user", "collector"))
ANY_USER = Depends(auth.current_user)
EXTENSION_USER = Depends(auth.current_extension_user)


# ---------- models ----------
# NIST-style common-password denylist (substring match, case-insensitive)
_COMMON_PASSWORDS = {
    "password", "admin", "root", "test", "guest", "demo", "default", "guest123",
    "password123", "123456", "qwerty", "abc123", "monkey", "letmein", "welcome",
    "shadow", "sunshine", "trustno1", "iloveyou", "princess", "football",
    "charlie", "donald", "access", "hello", "charlie2", "nicolash",
}

def _is_common_password(pw: str) -> bool:
    pw_lower = pw.lower()
    return any(pw_lower.startswith(c) or c in pw_lower for c in _COMMON_PASSWORDS)


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)


class NewUser(Credentials):
    role: str = "user"


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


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
    reason: str = ""


class ExtensionObservation(BaseModel):
    origin: str
    url: str | None = None
    method: str = "GET"
    status_code: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookie_names: list[str] = Field(default_factory=list)
    forms: list[dict] = Field(default_factory=list)
    scripts: list[str] = Field(default_factory=list)


_EXTENSION_SAFE_HEADERS = {
    "content-security-policy", "server", "x-powered-by", "content-type",
    "strict-transport-security", "x-frame-options", "x-content-type-options",
    "referrer-policy", "permissions-policy",
}


class RepeaterBody(BaseModel):
    method: str = Field("GET", max_length=10)
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict)


class CvssV4Body(BaseModel):
    vector: str = Field(min_length=20, max_length=512)


class FindingCvssV4Body(CvssV4Body):
    reviewed: bool = True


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
    username = auth.normalize_username(body.username)
    if not 3 <= len(username) <= 64:
        raise HTTPException(422, "Username must contain 3 to 64 characters after normalization")
    with db.tx() as c:
        if c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] > 0:
            raise HTTPException(409, "Already bootstrapped")
        c.execute("INSERT INTO users(username,username_norm,pw_hash,role,created_at) VALUES (?,?,?,?,datetime('now'))",
                  (username, username, security.hash_password(body.password), "admin"))
        audit.append(username, "user.bootstrap_admin", {}, c)
    return {"ok": True}


@router.post("/auth/login")
def login(body: Credentials, request: Request):
    username = auth.normalize_username(body.username)
    client_ip = auth.normalize_client_ip(request.client.host if request.client else None)
    auth.check_login_allowed(username, client_ip)
    with db.read() as c:
        rows = c.execute("SELECT * FROM users WHERE username_norm=? LIMIT 2", (username,)).fetchall()
    row = rows[0] if len(rows) == 1 else None
    password_ok = security.verify_password(body.password, row["pw_hash"] if row else _DUMMY_PASSWORD_HASH)
    ok = bool(row) and password_ok
    auth.record_login(username, ok, client_ip)
    audit.append(username, "auth.login" if ok else "auth.login_failed", {})
    if not ok:
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": security.make_token(row["id"], row["role"], row["username"]), "token_type": "bearer", "role": row["role"]}


@router.get("/auth/me")
def me(user: dict = ANY_USER):
    return user


@router.post("/auth/logout")
def logout(user: dict = ANY_USER):
    """Increment the user's token_version so all existing tokens become invalid."""
    with db.tx() as c:
        c.execute("UPDATE users SET token_version = token_version + 1 WHERE username=?", (user["username"],))
    return {"revoked": True}


@router.post("/auth/change-password")
def change_password(body: PasswordChange, user: dict = ANY_USER):
    if _is_common_password(body.new_password):
        raise HTTPException(400, "Password is on the common-password denylist")
    if body.current_password == body.new_password:
        raise HTTPException(400, "Choose a new password different from the current password")

    with db.tx() as c:
        row = c.execute("SELECT id, username, pw_hash FROM users WHERE id=?", (user["id"],)).fetchone()
        if not row or not security.verify_password(body.current_password, row["pw_hash"]):
            raise HTTPException(400, "Current password is incorrect")
        c.execute("UPDATE users SET pw_hash=?, token_version=token_version+1 WHERE id=?",
                  (security.hash_password(body.new_password), row["id"]))
        c.execute("DELETE FROM login_throttle WHERE username=? AND ip='*'", (auth.normalize_username(row["username"]),))
        audit.append(row["username"], "user.password_changed", {}, c)
    return {"ok": True, "session_revoked": True}


@router.get("/auth/users")
def list_users(admin: dict = ADMIN):
    with db.read() as c:
        rows = c.execute("SELECT id, username, role, created_at FROM users ORDER BY id").fetchall()
    return [dict(row) for row in rows]


@router.post("/auth/users")
def create_user(body: NewUser, admin: dict = ADMIN):
    if body.role not in auth.ROLES:
        raise HTTPException(400, f"role must be one of {auth.ROLES}")
    if _is_common_password(body.password):
        raise HTTPException(400, "Password is on the common-password denylist")
    username = auth.normalize_username(body.username)
    if not 3 <= len(username) <= 64:
        raise HTTPException(422, "Username must contain 3 to 64 characters after normalization")
    try:
        with db.tx() as c:
            if c.execute("SELECT 1 FROM users WHERE username_norm=? LIMIT 1", (username,)).fetchone():
                raise HTTPException(409, "Username already exists")
            c.execute("INSERT INTO users(username,username_norm,pw_hash,role,created_at) VALUES (?,?,?,?,datetime('now'))",
                      (username, username, security.hash_password(body.password), body.role))
            audit.append(admin["username"], "user.create", {"username": username, "role": body.role}, c)
    except HTTPException:
        raise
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


@router.get("/ct/discoveries")
def list_ct_discoveries(limit: int = 200, user: dict = ANY_USER):
    """Return persisted CT sightings owned by the caller (admin can see all)."""
    limit = max(1, min(limit, 1000))
    query = """SELECT c.id,c.authorization_id,c.hostname,c.source,c.scope_status,c.first_seen,c.last_seen,c.metadata_json
               FROM ct_discoveries c JOIN authorizations a ON a.id=c.authorization_id"""
    params: list[object] = []
    if user["role"] != "admin":
        query += " WHERE a.requested_by=?"
        params.append(user["id"])
    query += " ORDER BY c.last_seen DESC, c.id DESC LIMIT ?"
    params.append(limit)
    with db.read() as conn:
        rows = conn.execute(query, params).fetchall()
    return [{"id": row["id"], "authorization_id": row["authorization_id"], "hostname": row["hostname"],
             "source": row["source"], "scope_status": row["scope_status"], "first_seen": row["first_seen"],
             "last_seen": row["last_seen"], "metadata": json.loads(row["metadata_json"] or "{}")} for row in rows]


# ---------- jobs ----------
@router.get("/checks")
def list_checks(user: dict = ANY_USER):
    return [{"id": c.id, "title": c.title, "impact": c.impact, "est_requests": c.est_requests} for c in CHECKS.values()]


@router.get("/tools")
def list_tools(user: dict = ANY_USER):
    return tool_inventory()


@router.get("/capabilities")
def list_capabilities(user: dict = ANY_USER):
    tools = {item["id"]: item for item in tool_inventory()}
    return {
        "source": "runtime_capability_matrix",
        "capabilities": [
            {"id": "authorization_scope", "status": "implemented", "detail": "Verified authorization, scope, rate limits, and kill switch."},
            {"id": "nmap_inventory", "status": "implemented" if tools.get("nmap", {}).get("available") else "unavailable"},
            {"id": "certificate_transparency", "status": "continuous" if config.CT_POLL_S > 0 else "per_assessment", "detail": "Passive, scope-filtered CT candidate discovery; continuous worker polling is enabled only when VULNEX_CT_POLL_S is greater than zero."},
            {"id": "nuclei", "status": "opt_in" if tools.get("nuclei", {}).get("container_available") else "unavailable", "detail": "Reviewed-template Docker path; disabled by default."},
            {"id": "zap_baseline", "status": "opt_in" if tools.get("zap", {}).get("container_available") else "unavailable", "detail": "Passive baseline Docker path; disabled by default."},
            {"id": "safe_lab_validation", "status": "implemented", "detail": "GET-only XSS, API disclosure, JWT, and lab SSRF simulation probes."},
            {"id": "bola_confirmation", "status": "requires_approved_test_identities", "detail": "OpenAPI candidates are reported; cross-user confirmation is not automatic."},
            {"id": "sqli_confirmation", "status": "lab_candidate_only", "detail": "One inert quote GET probe may report a database error candidate in an attested lab; no exploit confirmation is attempted."},
            {"id": "cvss_v4", "status": "implemented", "detail": "CVSS v4.0 Base/Threat/Environmental vectors are evaluated with the FIRST MacroVector reference algorithm; contextual priority remains separate."},
            {"id": "finding_analysis", "status": "rule_based", "detail": "Deterministic plain-language impact, remediation, confidence, and priority explanations; no remote AI provider is assumed."},
            {"id": "extension_observations", "status": "implemented", "detail": "Authorization-gated passive observations with authenticated listing."},
            {"id": "transparent_reporting", "status": "implemented", "detail": "JSON, SARIF, and Markdown reports include not-tested stages."},
        ],
    }


@router.post("/cvss/v4/score")
def score_cvss_v4(body: CvssV4Body, user: dict = ANY_USER):
    """Score an explicitly supplied CVSS v4.0 vector for report preparation."""
    try:
        return cvss.evaluate_v4(body.vector)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/extension/authorization")
def extension_authorization(origin: str, user: dict = EXTENSION_USER):
    parsed = urlsplit(origin)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise HTTPException(400, "invalid origin")
    try:
        parsed.port
    except ValueError:
        raise HTTPException(400, "invalid origin")
    with db.read() as conn:
        rows = conn.execute("SELECT id FROM authorizations WHERE requested_by=? AND status='verified'", (user["id"],)).fetchall()
    for row in rows:
        record = authorization.load(row["id"])
        if record and record.scope and parsed.hostname in record.scope.domains:
            return {"authorized": True, "authorization_id": record.id, "origin": f"{parsed.scheme}://{parsed.netloc}"}
    return {"authorized": False, "reason": "not authorized - nothing is sent"}


@router.post("/extension/token")
def issue_extension_token(user: dict = OPERATOR):
    """Issue a short-lived token limited to passive extension routes."""
    ttl_minutes = min(max(config.TOKEN_TTL_MINUTES, 1), 60)
    token = security.make_token(
        user["id"], user["role"], user["username"], token_use="extension", ttl_minutes=ttl_minutes
    )
    expires_at = int(datetime.now(timezone.utc).timestamp()) + ttl_minutes * 60
    return {"access_token": token, "token_type": "bearer", "expires_at": expires_at}


@router.post("/extension/observations")
def extension_observation(body: ExtensionObservation, user: dict = EXTENSION_USER):
    status = extension_authorization(body.origin, user)
    if not status.get("authorized"):
        raise HTTPException(403, "origin is not covered by an active verified authorization")
    # Enforce the passive-collection contract server-side as well as in the
    # browser extension. A compromised/outdated extension must not be able to
    # persist cookies, authorization headers, request bodies, or arbitrary
    # sensitive response headers.
    safe_headers = {
        str(name).lower(): str(value)[:1024]
        for name, value in body.headers.items()
        if str(name).lower() in _EXTENSION_SAFE_HEADERS
    }
    supplied_url = urlsplit(body.url or body.origin)
    origin_url = urlsplit(body.origin)
    try:
        same_origin = (
            supplied_url.scheme == origin_url.scheme
            and supplied_url.hostname == origin_url.hostname
            and supplied_url.port == origin_url.port
            and not supplied_url.username
            and not supplied_url.password
        )
    except ValueError:
        same_origin = False
    safe_url = f"{origin_url.scheme}://{origin_url.netloc}{supplied_url.path if same_origin else '/'}"[:2048]
    safe_observation = {
        "origin": body.origin,
        "url": safe_url,
        "method": body.method.upper()[:10] if body.method else "GET",
        "status_code": body.status_code if body.status_code is not None and 100 <= body.status_code <= 599 else None,
        "headers": safe_headers,
        "cookie_names": [],
        "forms": [],
        "scripts": [str(script)[:512] for script in body.scripts[:50]],
        "source": "browser_extension",
        "confidence": "client_reported",
    }
    with db.tx() as conn:
        conn.execute("INSERT INTO extension_observations(origin,user_id,observation_json,created_at) VALUES(?,?,?,datetime('now'))",
                     (body.origin, user["id"], json.dumps(safe_observation)))
    audit.append(user["username"], "extension.observation", {"origin": body.origin, "source": "browser_extension"})
    return {"stored": True, "source": "browser_extension", "confidence": "client_reported", "finding_created": False}


@router.get("/extension/observations")
def list_extension_observations(limit: int = 100, user: dict = OPERATOR):
    """Return the caller's redacted passive browser observations for review."""
    limit = max(1, min(limit, 500))
    with db.read() as conn:
        rows = conn.execute(
            "SELECT id, origin, observation_json, created_at FROM extension_observations "
            "WHERE user_id=? ORDER BY id DESC LIMIT ?", (user["id"], limit)).fetchall()
    output = []
    for row in rows:
        try:
            observation = json.loads(row["observation_json"])
        except (TypeError, json.JSONDecodeError):
            observation = {}
        output.append({"id": row["id"], "origin": row["origin"], "observation": observation,
                       "created_at": row["created_at"]})
    return output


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
            item["contextual_risk"] = findings.contextual_risk_details(row, lab_mode=bool(rec.lab_mode) if rec else False)
            item["evidence_ids"] = [r["evidence_id"] for r in c.execute(
                "SELECT evidence_id FROM finding_evidence WHERE finding_id=? ORDER BY attached_at", (row["id"],)
            ).fetchall()]
            if not item["evidence_ids"]:
                item["evidence_ids"] = [row["evidence_id"]]
            evidence_rows = c.execute(
                "SELECT id, body_excerpt AS excerpt FROM evidence WHERE id IN "
                "(SELECT evidence_id FROM finding_evidence WHERE finding_id=? UNION "
                "SELECT evidence_id FROM findings WHERE id=?) ORDER BY id LIMIT 3",
                (row["id"], row["id"]),
            ).fetchall()
            item["analysis"] = analyst.analyze(item, [dict(evidence) for evidence in evidence_rows])
            if row["cvss_v4_vector"]:
                try:
                    item["cvss_v4"] = cvss.evaluate_v4(row["cvss_v4_vector"])
                except ValueError:
                    item["cvss_v4"] = {"status": "invalid_vector", "vector": row["cvss_v4_vector"]}
            else:
                item["cvss_v4"] = {"status": "not_assigned"}
            output.append(item)
    return output


@router.put("/jobs/{job_id}/findings/{finding_id}/cvss-v4")
def assign_finding_cvss_v4(job_id: int, finding_id: int, body: FindingCvssV4Body, user: dict = OPERATOR):
    """Attach a reviewed CVSS v4 vector to a finding; never infer one from severity."""
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    try:
        scored = cvss.evaluate_v4(body.vector)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    with db.tx() as conn:
        row = conn.execute("SELECT id FROM findings WHERE id=? AND job_id=?", (finding_id, job_id)).fetchone()
        if not row:
            raise HTTPException(404, "finding not found")
        conn.execute("UPDATE findings SET cvss_v4_vector=? WHERE id=?", (scored["vector"], finding_id))
        audit.append(user["username"], "finding.cvss_v4_assigned", {"job": job_id, "finding": finding_id,
                                                                       "score": scored["score"]}, conn)
    return {"finding_id": finding_id, "cvss_v4": scored}


@router.get("/jobs/{job_id}/report")
def job_report(job_id: int, user: dict = ANY_USER):
    job = _guard(jobs.get_job, job_id)
    if user["role"] != "admin" and job["requested_by"] != user["id"]:
        raise HTTPException(404, "job not found")
    not_tested = [{"stage": stage["stage_key"], "status": stage["status"],
                   "reason": stage.get("error") or stage.get("summary", {}).get("reason", "")}
                  for stage in job.get("stages", []) if stage["status"] in ("skipped", "failed", "blocked")]
    return {"generated_at": datetime.now(timezone.utc).isoformat(),
            "assessment": job, "coverage": job["coverage_summary"],
            "not_tested": not_tested, "findings": job_findings(job_id, user)}


@router.get("/jobs/{job_id}/report/markdown")
def job_report_markdown(job_id: int, user: dict = ANY_USER):
    report = job_report(job_id, user)
    assessment = report["assessment"]
    lines = ["# VULNEX Authorized Assessment Report", "", f"Generated: {report['generated_at']}",
             f"Target: `{assessment['target_url']}`", f"State: **{assessment['state']}**", "",
             "## Coverage", "", f"{report['coverage']['completed_checks']}/{report['coverage']['planned_checks']} selected checks completed.", ""]
    if report["not_tested"]:
        lines += ["## Not tested or incomplete", ""] + [f"- `{item['stage']}` ({item['status']}): {item['reason']}" for item in report["not_tested"]] + [""]
    lines += ["## Findings", ""]
    if not report["findings"]:
        lines.append("No findings were recorded.")
    for finding in report["findings"]:
        cvss_line = "CVSS v4: not assigned"
        if finding.get("cvss_v4", {}).get("score") is not None:
            cvss_line = f"CVSS v4: **{finding['cvss_v4']['score']} ({finding['cvss_v4']['severity']})** — `{finding['cvss_v4']['vector']}`"
        analysis = finding.get("analysis") or {}
        lines += [f"### {finding['title']}", f"- Severity: **{finding['severity']}**", f"- Asset: `{finding['asset']}`",
                  f"- Confidence: **{finding['confidence']}**",
                  f"- {cvss_line}",
                  f"- Contextual triage: **{finding.get('contextual_risk', {}).get('score', '—')}/100** (not CVSS)", "", finding["description"], "",
                  f"**Analysis source: {analysis.get('source', 'not available')}**",
                  f"**Why it matters:** {analysis.get('why_it_matters', 'Review the finding evidence.')}",
                  f"**Priority rationale:** {analysis.get('priority_rationale', 'Use the severity, confidence, and contextual score.')}",
                  f"**Remediation:** {finding['remediation']}", ""]
    return Response("\n".join(lines), media_type="text/markdown")


@router.get("/jobs/{job_id}/report/sarif")
def job_report_sarif(job_id: int, user: dict = ANY_USER):
    report = job_report(job_id, user)
    return sarif.from_findings(report["findings"])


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
    if body.engaged:
        control.engage_kill_switch(body.reason or "admin request", admin["username"])
    else:
        control.disengage_kill_switch(body.reason or "admin request", admin["username"])
    return {"engaged": control.is_engaged()}
