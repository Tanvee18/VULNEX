"""Scan job state machine, scan-plan preview, approvals and the runner."""
import json
import math
import re
from urllib.parse import urljoin, urlsplit

from . import audit, authorization, config, control, ct_monitor, db, findings, netguard, tool_adapters, traffic
from .authorization import IMPACT_ORDER, host_in_domains
from .checks import CHECKS, CheckContext
from .scoped_executor import EgressError, ScopedExecutor, ScopeGate, ScopeViolation
from .util import iso

TRANSITIONS = {
    "queued": {"awaiting_approval", "running", "cancelled"},
    "awaiting_approval": {"approved", "cancelled"},
    "approved": {"queued", "running", "cancelled"},
    "running": {"queued", "done", "failed", "cancelled"},
    "done": set(), "failed": set(), "cancelled": set(),
}


class JobError(Exception):
    pass


def _row(job_id: int):
    with db.read() as c:
        return c.execute("SELECT * FROM scan_jobs WHERE id=?", (job_id,)).fetchone()


def _set_state(conn, job_id: int, new: str, actor: str, extra: dict | None = None, error: str | None = None):
    row = conn.execute("SELECT state FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
    if new not in TRANSITIONS[row["state"]]:
        raise JobError(f"illegal transition {row['state']} -> {new}")
    conn.execute("UPDATE scan_jobs SET state=?, updated_at=?, error=COALESCE(?, error) WHERE id=?",
                 (new, iso(), error, job_id))
    audit.append(actor, f"job.{new}", {"job": job_id, **(extra or {})}, conn)


def _stage(job_id: int, key: str, status: str, actor: str, *, tool: str | None = None,
           summary: dict | None = None, error: str | None = None) -> None:
    now = iso()
    started = now if status == "running" else None
    finished = None if status == "running" else now
    with db.tx() as c:
        c.execute(
            "INSERT INTO job_stages(job_id,stage_key,status,tool,started_at,finished_at,summary_json,error) "
            "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(job_id,stage_key) DO UPDATE SET "
            "status=excluded.status,tool=excluded.tool,started_at=CASE WHEN excluded.status='running' "
            "THEN excluded.started_at ELSE job_stages.started_at END, "
            "finished_at=excluded.finished_at,summary_json=excluded.summary_json,error=excluded.error",
            (job_id, key, status, tool, started, finished,
             json.dumps(summary or {}, sort_keys=True), error),
        )
        audit.append(actor, "job.stage", {"job": job_id, "stage": key, "status": status,
                                          "tool": tool, "error": error}, c)


def _save_asset(job_id: int, hostname: str, asset_type: str, source: str,
                scope_status: str, metadata: dict | None = None) -> None:
    with db.tx() as c:
        c.execute(
            "INSERT INTO assets(job_id,hostname,asset_type,source,scope_status,metadata_json,first_seen) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(job_id,hostname,asset_type,source) DO UPDATE SET "
            "scope_status=excluded.scope_status,metadata_json=excluded.metadata_json",
            (job_id, hostname, asset_type, source, scope_status,
             json.dumps(metadata or {}, sort_keys=True), iso()),
        )


def _close_running_stages(job_id: int, actor: str, status: str, error: str) -> None:
    now = iso()
    with db.tx() as c:
        rows = c.execute("SELECT stage_key FROM job_stages WHERE job_id=? AND status='running'", (job_id,)).fetchall()
        for row in rows:
            c.execute("UPDATE job_stages SET status=?,finished_at=?,error=? WHERE job_id=? AND stage_key=?",
                      (status, now, error, job_id, row["stage_key"]))
            audit.append(actor, "job.stage", {"job": job_id, "stage": row["stage_key"],
                                               "status": status, "error": error}, c)


def build_plan(rec, target_url: str, check_ids: list[str]) -> dict:
    checks = [CHECKS[c] for c in check_ids]
    installed_tools = {item["id"]: item["available"] for item in tool_adapters.tool_inventory()}
    impact = max((c.impact for c in checks), key=lambda i: IMPACT_ORDER[i])
    nmap_probe_factor = 4 if installed_tools.get("nmap") else 1
    port_probes = len(rec.scope.ports) * nmap_probe_factor if "network-surface" in check_ids else 0
    is_https = urlsplit(target_url).scheme.lower() == "https"
    check_plans = [{"id": c.id, "title": c.title, "applicable": c.id != "tls-configuration" or is_https,
                    "impact": c.impact,
                    "est_requests": port_probes if c.id == "network-surface" else
                    (0 if c.id == "tls-configuration" and not is_https else c.est_requests)}
                   for c in checks]
    redirect_allowance = config.MAX_REDIRECTS * sum(c.id == "security-headers" for c in checks)
    api_replay_budget = config.API_REPLAY_MAX_OPERATIONS if "api-spec-discovery" in check_ids else 0
    budget = sum(c["est_requests"] for c in check_plans) + redirect_allowance + api_replay_budget + 3
    rps = min(rec.rate_limit_rps, 20)
    return {
        "target": target_url,
        "checks": check_plans,
        "impact_class": impact,
        "request_budget": budget,
        "rate_limit_rps": rps,
        "est_duration_s": math.ceil(budget / rps + port_probes * config.PORT_PROBE_TIMEOUT_S),
        "methods": ["GET", "HEAD", "OPTIONS", "TCP connect"],
        "excluded_paths": rec.scope.excluded_paths,
        "pipeline": [
            {"id": "passive_discovery", "tool": "Subfinder + Amass (passive, optional)", "mode": "passive",
             "selected": not rec.lab_mode and not bool(netguard.parse_ip(rec.domain)),
             "reason": "Not applicable for localhost/private IP lab targets; public passive lookup is intentionally skipped" if rec.lab_mode or netguard.parse_ip(rec.domain) else "Will run when Subfinder or Amass is available; candidates still require scope approval"},
            {"id": "network_inventory", "tool": "Nmap TCP connect or Surface Scout fallback", "mode": "safe-active",
             "selected": "network-surface" in check_ids,
             "reason": "Network check selected" if "network-surface" in check_ids else "Network check not selected"},
            {"id": "api_discovery", "tool": "VULNEX OpenAPI/Swagger path checks", "mode": "safe-active",
             "selected": "api-spec-discovery" in check_ids,
             "reason": "API schema check selected" if "api-spec-discovery" in check_ids else "API schema check not selected"},
            {"id": "web_checks", "tool": "VULNEX HTTP checks", "mode": "safe-active",
             "selected": any(item.id not in ("network-surface", "api-spec-discovery") for item in checks),
             "reason": "Selected built-in HTTP checks"},
            {"id": "zap_passive", "tool": "OWASP ZAP", "mode": "gated", "selected": False,
             "reason": "ZAP is not installed" if not installed_tools.get("zap") else
             "Isolated worker egress adapter is not configured"},
            {"id": "nuclei_templates", "tool": "Nuclei", "mode": "gated", "selected": False,
             "reason": "Nuclei is not installed" if not installed_tools.get("nuclei") else
             "Reviewed safe-template allowlist and enforced egress policy are not configured"},
        ],
        "approvals_required": 2 if impact == "intrusive" else 1,
        "note": "Scoped detection only: TCP connect probes send no application payload; HTTP checks use GET/HEAD.",
    }


def create_job(user: dict, authorization_id: int, target_url: str, check_ids: list[str] | None) -> dict:
    rec = authorization.load(authorization_id)
    if not rec:
        raise JobError("authorization not found")
    if user["role"] != "admin" and rec.requested_by != user["id"]:
        raise PermissionError("not your authorization")
    why = rec.inactive_reason()
    if why:
        raise JobError(f"authorization is not usable: {why}")
    check_ids = check_ids or list(CHECKS)
    unknown = [c for c in check_ids if c not in CHECKS]
    if unknown:
        raise JobError(f"unknown checks: {unknown}")
    plan = build_plan(rec, target_url, check_ids)
    if plan["impact_class"] not in rec.allowed_classes:
        raise JobError(f"impact class '{plan['impact_class']}' is not allowed by this authorization")
    decision = ScopeGate(rec).check_url(target_url)       # fail early, before anyone approves
    if not decision.allowed:
        raise JobError(f"target rejected by scope gate: {decision.code} - {decision.reason}")
    with db.tx() as c:
        cur = c.execute(
            "INSERT INTO scan_jobs(authorization_id,target_url,state,checks_json,impact_class,requested_by,"
            "plan_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (authorization_id, target_url, "queued", json.dumps(check_ids), plan["impact_class"],
             user["id"], json.dumps(plan), iso(), iso()))
        job_id = cur.lastrowid
        audit.append(user["username"], "job.create", {"job": job_id, "plan": plan}, c)
        _set_state(c, job_id, "awaiting_approval", user["username"])
    return get_job(job_id)


def approve(job_id: int, approver: dict) -> dict:
    with db.tx() as c:
        row = c.execute("SELECT * FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            raise JobError("job not found")
        if row["state"] != "awaiting_approval":
            raise JobError(f"job is {row['state']}, not awaiting approval")
        plan = json.loads(row["plan_json"])
        approvals = json.loads(row["approvals_json"])
        if approver["id"] in approvals:
            raise JobError("you already approved this job")
        if plan["approvals_required"] > 1 and approver["id"] == row["requested_by"]:
            raise JobError("intrusive jobs need approvers other than the requester")
        approvals.append(approver["id"])
        c.execute("UPDATE scan_jobs SET approvals_json=? WHERE id=?", (json.dumps(approvals), job_id))
        audit.append(approver["username"], "job.approval", {"job": job_id, "n": len(approvals)}, c)
        if len(approvals) >= plan["approvals_required"]:
            _set_state(c, job_id, "approved", approver["username"])
    return get_job(job_id)


def cancel(job_id: int, actor: dict) -> dict:
    row = _row(job_id)
    if not row:
        raise JobError("job not found")
    if actor["role"] != "admin" and row["requested_by"] != actor["id"]:
        raise PermissionError("not your job")
    with db.tx() as c:
        _set_state(c, job_id, "cancelled", actor["username"])
    return get_job(job_id)


def repeater(job_id: int, actor: dict, method: str, url: str,
             headers: dict[str, str] | None = None) -> dict:
    """Send one safe, authorized request through the same scope gate as assessments."""
    job = get_job(job_id)
    if actor["role"] != "admin" and job["requested_by"] != actor["id"]:
        raise PermissionError("not your job")
    method = method.upper()
    if method not in ("GET", "HEAD", "OPTIONS"):
        raise JobError("Repeater allows GET, HEAD, or OPTIONS only")
    if not url or len(url) > 2048:
        raise JobError("a target URL of at most 2048 characters is required")
    safe_headers: dict[str, str] = {}
    blocked = {"host", "connection", "content-length", "transfer-encoding", "cookie",
               "set-cookie", "proxy-authorization", "proxy-connection", "upgrade"}
    if headers and len(headers) > 16:
        raise JobError("at most 16 request headers are allowed")
    for name, value in (headers or {}).items():
        if (not name or len(name) > 100 or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_|~-]+", name)
                or name.lower() in blocked or len(value) > 2048
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            raise JobError("request header is invalid or disallowed")
        safe_headers[name] = value
    rec = authorization.load(job["authorization_id"])
    if not rec or rec.inactive_reason():
        raise JobError("the job authorization is no longer active")
    gate = ScopeGate(rec)
    decision = gate.check_url(url)
    if not decision.allowed:
        raise JobError(f"target rejected by scope gate: {decision.code} - {decision.reason}")
    saved_record: list[int] = []
    executor = ScopedExecutor(
        gate, audit_fn=lambda action, detail: audit.append(actor["username"], action, detail),
        rps=min(rec.rate_limit_rps, config.MAX_RPS), budget=1, job_id=job_id, actor=actor["username"],
        on_fetch=lambda result: saved_record.append(traffic.record(job_id, result)))
    try:
        result = executor.fetch(url, method=method, headers=safe_headers or None, follow_redirects=False)
    except ScopeViolation as exc:
        raise JobError(f"request blocked by scope control: {exc.decision.code}") from exc
    except EgressError as exc:
        raise JobError("request could not be completed within the assessment controls") from exc
    record = traffic.get_record(job_id, saved_record[0]) if saved_record else None
    if not record:
        raise JobError("request completed but traffic record could not be loaded")
    audit.append(actor["username"], "traffic.repeater", {"job": job_id, "method": method,
                                                          "url": record["url"], "status": result.status})
    return record


def set_paused(job_id: int, actor: dict, paused: bool) -> dict:
    row = _row(job_id)
    if not row:
        raise JobError("job not found")
    if actor["role"] != "admin" and row["requested_by"] != actor["id"]:
        raise PermissionError("not your job")
    if row["state"] != "running":
        raise JobError("only running assessments can be paused or resumed")
    with db.tx() as conn:
        conn.execute("UPDATE scan_jobs SET pause_requested=?,updated_at=? WHERE id=?",
                     (1 if paused else 0, iso(), job_id))
        audit.append(actor["username"], "job.pause_requested" if paused else "job.resumed",
                     {"job": job_id}, conn)
    return get_job(job_id)


def enqueue(job_id: int, actor: dict) -> dict:
    row = _row(job_id)
    if not row:
        raise JobError("job not found")
    if actor["role"] != "admin" and row["requested_by"] != actor["id"]:
        raise PermissionError("not your job")
    with db.tx() as c:
        _set_state(c, job_id, "queued", actor["username"], {"queue": "sqlite"})
    return get_job(job_id)


def recover_interrupted_jobs(actor: str = "worker") -> int:
    """Requeue jobs left running by a stopped single-worker local installation."""
    with db.tx() as c:
        rows = c.execute("SELECT id FROM scan_jobs WHERE state='running'").fetchall()
        for row in rows:
            _set_state(c, row["id"], "queued", actor, {"recovered_after_worker_restart": True})
    return len(rows)


def run_next_job(actor_name: str = "worker") -> bool:
    with db.read() as c:
        row = c.execute("SELECT id FROM scan_jobs WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
    if not row:
        return False
    run_job(row["id"], actor_name)
    return True


def run_job(job_id: int, actor_name: str = "runner") -> None:
    """Runs the staged pipeline; external network scanners receive only scope-checked IPs/ports."""
    with db.tx() as c:
        row = c.execute("SELECT * FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
        if not row or row["state"] not in ("approved", "queued"):
            return
        _set_state(c, job_id, "running", actor_name)
    row = _row(job_id)
    coverage: list[dict] = []
    ex = None
    check_ids = json.loads(row["checks_json"])
    target = urlsplit(row["target_url"])
    try:
        rec = authorization.load(row["authorization_id"])
        if not rec:
            raise EgressError("authorization record no longer exists")
        plan = json.loads(row["plan_json"])
        gate = ScopeGate(rec)
        initial_decision = gate.check_url(row["target_url"])
        if not initial_decision.allowed:
            raise EgressError(f"authorization revalidation failed: {initial_decision.code}")
        ex = ScopedExecutor(
            gate, audit_fn=lambda a, d: audit.append(actor_name, a, d),
            should_stop=lambda: _row(job_id)["state"] == "cancelled",
            rps=plan["rate_limit_rps"], budget=plan["request_budget"], job_id=job_id, actor=actor_name,
            on_fetch=lambda result: traffic.record(job_id, result),
            should_pause=lambda: bool(_row(job_id)["pause_requested"]))
        ctx = CheckContext(ex, row["target_url"], coverage)
        _save_asset(job_id, rec.domain, "hostname", "submitted_target", "authorized")

        # Passive discovery creates candidates only. Discovered hosts are never silently scanned.
        _stage(job_id, "passive_discovery", "running", actor_name, tool="Subfinder + Amass")
        if rec.lab_mode or netguard.parse_ip(rec.domain):
            _stage(job_id, "passive_discovery", "skipped", actor_name, tool="Subfinder",
                   summary={"reason": "Passive public-source discovery is skipped for local/IP lab targets."})
        else:
            try:
                passive_tools = (tool_adapters.discover_subdomains, tool_adapters.discover_subdomains_amass)
                all_candidates: dict[str, list[str]] = {}
                tool_errors: dict[str, str] = {}
                stop_tool = lambda: control.is_engaged() or _row(job_id)["state"] == "cancelled"
                for discover in passive_tools:
                    try:
                        source, candidates = discover(rec.domain, should_stop=stop_tool)
                        if source:
                            all_candidates[source] = candidates
                    except InterruptedError as exc:
                        if _row(job_id)["state"] == "cancelled":
                            raise EgressError("job cancelled") from exc
                        raise EgressError("kill switch engaged") from exc
                    except Exception as exc:
                        tool_errors[discover.__name__] = f"{type(exc).__name__}: {exc}"
                try:
                    ct_names = ct_monitor.discover(rec.domain)
                    if ct_names:
                        all_candidates["certificate_transparency"] = ct_names
                except Exception as exc:
                    tool_errors["certificate_transparency"] = f"{type(exc).__name__}: {exc}"
                if not all_candidates:
                    passive_status = "failed" if tool_errors else "skipped"
                    _stage(job_id, "passive_discovery", passive_status, actor_name,
                           tool="Subfinder + Amass", summary={
                               "reason": "Installed passive discovery tool(s) failed; see sanitized tool errors." if tool_errors
                               else "Subfinder and Amass executables are not available to the worker.",
                               "errors": tool_errors})
                else:
                    merged: dict[str, set[str]] = {}
                    for source, candidates in all_candidates.items():
                        for hostname in candidates:
                            merged.setdefault(hostname, set()).add(source)
                    for hostname, sources in merged.items():
                        declared = host_in_domains(hostname, rec.scope.domains)
                        _save_asset(job_id, hostname, "hostname", ",".join(sorted(sources)),
                                    "in_scope_candidate" if declared else "candidate_requires_scope",
                                    {"automatically_scanned": False})
                    _stage(job_id, "passive_discovery", "completed", actor_name,
                           tool="Subfinder + Amass", summary={"candidate_count": len(merged),
                           "tools": {name: len(items) for name, items in all_candidates.items()},
                           "errors": tool_errors, "automatically_scanned": False,
                           "note": "Candidates require explicit scope before active checks."})
            except InterruptedError as exc:
                if _row(job_id)["state"] == "cancelled":
                    raise EgressError("job cancelled") from exc
                raise EgressError("kill switch engaged") from exc
            except Exception as exc:
                _stage(job_id, "passive_discovery", "failed", actor_name, tool="Subfinder",
                       error=f"{type(exc).__name__}: {exc}")

        nmap_used = False
        if "network-surface" in check_ids:
            _stage(job_id, "network_inventory", "running", actor_name, tool="Nmap")
            nmap_reason = None
            nmap_binary_available = any(item["id"] == "nmap" and item["available"]
                                         for item in tool_adapters.tool_inventory())
            if nmap_binary_available:
                ips: set[str] = set()
                gate_blocked: list[dict] = []
                host = target.hostname or ""
                authority = f"[{host}]" if ":" in host else host
                for port in rec.scope.ports:
                    probe_url = f"{target.scheme}://{authority}:{port}/"
                    decision = gate.check_url(probe_url)
                    if decision.allowed:
                        ips.update(decision.ips)
                    else:
                        gate_blocked.append({"check_id": "nmap-network", "probe": f"tcp/{port}",
                                             "status": "blocked", "reason": decision.code})
                coverage.extend(gate_blocked)
                estimated_probes = len(ips) * len(rec.scope.ports) * 4
                if gate_blocked:
                    nmap_reason = "one or more target/port decisions were blocked by scope policy"
                elif not ips:
                    nmap_reason = "scope gate returned no validated target addresses"
                elif ex.budget is not None and ex.requests_made + estimated_probes > ex.budget:
                    nmap_reason = "Nmap probe estimate exceeds the remaining job request budget"
                else:
                    try:
                        source, results = tool_adapters.nmap_tcp_connect(
                            sorted(ips), rec.scope.ports, plan["rate_limit_rps"],
                            should_stop=lambda: control.is_engaged() or _row(job_id)["state"] == "cancelled")
                        ex.account_external(estimated_probes)
                        result_map = {(item["address"], item["port"]): item for item in results}
                        for ip in sorted(ips):
                            for port in rec.scope.ports:
                                result = result_map.get((ip, port), {"state": "unknown", "service": "unidentified", "reason": ""})
                                coverage.append({"check_id": "nmap-network", "probe": f"{ip}:tcp/{port}",
                                                 "status": result["state"],
                                                 "reason": f"Nmap TCP connect; service hint: {result['service']}; {result['reason']}".strip()})
                        nmap_used = True
                        _stage(job_id, "network_inventory", "completed", actor_name, tool=source,
                               summary={"addresses": len(ips), "ports_per_address": len(rec.scope.ports),
                                        "open_ports": sum(item["state"] == "open" for item in results),
                                        "requests_accounted": estimated_probes})
                    except InterruptedError as exc:
                        if _row(job_id)["state"] == "cancelled":
                            raise EgressError("job cancelled") from exc
                        raise EgressError("kill switch engaged") from exc
                    except EgressError:
                        raise
                    except Exception as exc:
                        nmap_reason = f"Nmap could not complete ({type(exc).__name__}); native scoped fallback used"
            else:
                nmap_reason = "Nmap is not installed; native scoped Surface Scout fallback used"

            if not nmap_used:
                try:
                    CHECKS["network-surface"].run(ctx)
                    _stage(job_id, "network_inventory", "completed", actor_name, tool="VULNEX Surface Scout",
                           summary={"fallback_reason": nmap_reason or "Nmap was unavailable",
                                    "ports_checked": len(rec.scope.ports)})
                except ScopeViolation as exc:
                    coverage.append({"check_id": "network-surface", "probe": "*", "status": "blocked",
                                     "reason": f"{exc.decision.code}: {exc.decision.reason}"})
                    _stage(job_id, "network_inventory", "blocked", actor_name, tool="VULNEX Surface Scout",
                           error=exc.decision.code)
        else:
            _stage(job_id, "network_inventory", "skipped", actor_name,
                   summary={"reason": "Network inventory was not selected in the scan plan."})

        if "api-spec-discovery" in check_ids:
            _stage(job_id, "api_discovery", "running", actor_name, tool="VULNEX API schema probe")
            try:
                api_drafts = CHECKS["api-spec-discovery"].run(ctx)
                if api_drafts:
                    with db.tx() as c:
                        for draft in api_drafts:
                            findings.store(c, job_id, draft)
                specs = [item for item in coverage if item.get("check_id") == "api-spec-discovery" and item.get("status") == "found"]
                for spec in specs:
                    for operation in spec.get("operations", []):
                        label = f"{operation['method']} {operation['path']}"
                        _save_asset(job_id, label, "api_operation", spec["probe"], "declared", operation)
                replayed: set[str] = set()
                replay_skipped = {"non_get_or_parameterized": 0, "limit_or_duplicate": 0}
                for spec in specs:
                    for operation in spec.get("operations", []):
                        path = operation.get("path", "")
                        if operation.get("method") != "GET" or "{" in path or "}" in path:
                            replay_skipped["non_get_or_parameterized"] += 1
                            continue
                        if re.search(r"(?:^|/)(?:logout|signout|delete|remove|unsubscribe|reset|revoke|terminate|disable|deactivate)(?:/|$)", path, re.I):
                            replay_skipped["non_get_or_parameterized"] += 1
                            continue
                        candidate = urljoin(row["target_url"], path)
                        target_parts, candidate_parts = urlsplit(row["target_url"]), urlsplit(candidate)
                        if (candidate_parts.scheme.lower(), candidate_parts.netloc.lower()) != (
                                target_parts.scheme.lower(), target_parts.netloc.lower()):
                            coverage.append({"check_id": "api-spec-replay", "probe": path, "status": "blocked",
                                             "reason": "OpenAPI path resolved outside the original origin."})
                            continue
                        if candidate in replayed or len(replayed) >= config.API_REPLAY_MAX_OPERATIONS:
                            replay_skipped["limit_or_duplicate"] += 1
                            continue
                        replayed.add(candidate)
                        try:
                            response = ex.fetch(candidate, method="GET", follow_redirects=False)
                            coverage.append({"check_id": "api-spec-replay", "probe": path, "status": "tested",
                                             "reason": f"Safe GET replay returned HTTP {response.status}."})
                        except ScopeViolation as exc:
                            coverage.append({"check_id": "api-spec-replay", "probe": path, "status": "blocked",
                                             "reason": exc.decision.code})
                        except EgressError:
                            current = _row(job_id)
                            if control.is_engaged() or (current and current["state"] == "cancelled"):
                                raise
                            coverage.append({"check_id": "api-spec-replay", "probe": path, "status": "failed",
                                             "reason": "Safe GET replay could not complete within assessment controls."})
                            break
                _stage(job_id, "api_discovery", "completed", actor_name, tool="VULNEX API schema probe",
                       summary={"specs_found": len(specs),
                                "operations_inventoried": sum(len(item.get("operations", [])) for item in specs),
                                "safe_get_replays": sum(item.get("check_id") == "api-spec-replay" and item.get("status") == "tested" for item in coverage),
                                "replay_skipped": replay_skipped,
                                "note": "Only same-origin GET operations without path parameters are replayed; external servers and state-changing methods are not sent."})
            except ScopeViolation as exc:
                _stage(job_id, "api_discovery", "blocked", actor_name, tool="VULNEX API schema probe",
                       error=exc.decision.code)
        else:
            _stage(job_id, "api_discovery", "skipped", actor_name,
                   summary={"reason": "API schema discovery was not selected in the scan plan."})

        web_check_ids = [cid for cid in check_ids if cid not in ("network-surface", "api-spec-discovery")]
        if web_check_ids:
            _stage(job_id, "web_checks", "running", actor_name, tool="VULNEX HTTP checks")
        for cid in web_check_ids:
            check = CHECKS[cid]
            try:
                drafts = check.run(ctx)
            except ScopeViolation as exc:
                coverage.append({"check_id": cid, "probe": "*", "status": "blocked",
                                 "reason": f"{exc.decision.code}: {exc.decision.reason}"})
                continue
            if not any(entry.get("check_id") == cid for entry in coverage):
                coverage.append({"check_id": cid, "probe": "*", "status": "tested", "reason": ""})
            with db.tx() as c:
                for draft in drafts:
                    findings.store(c, job_id, draft)
        if web_check_ids:
            _stage(job_id, "web_checks", "completed", actor_name, tool="VULNEX HTTP checks",
                   summary={"checks_run": web_check_ids})
        else:
            _stage(job_id, "web_checks", "skipped", actor_name,
                   summary={"reason": "No built-in HTTP checks were selected in the scan plan."})

        _stage(job_id, "passive_analysis", "running", actor_name, tool="VULNEX passive response analyzer")
        passive_drafts = traffic.passive_findings(job_id)
        with db.tx() as c:
            for draft in passive_drafts:
                findings.store(c, job_id, draft)
        _stage(job_id, "passive_analysis", "completed", actor_name,
               tool="VULNEX passive response analyzer",
               summary={"responses_analyzed": traffic.list_records(job_id, limit=1)["total"],
                        "observations": len(passive_drafts)})

        installed_tools = {item["id"]: item["available"] for item in tool_adapters.tool_inventory()}
        zap_ready = config.ZAP_ENABLED and tool_adapters.zap_docker_available()
        if zap_ready:
            _stage(job_id, "zap_passive", "running", actor_name, tool="OWASP ZAP Docker")
            try:
                alerts = tool_adapters.zap_docker_baseline(
                    row["target_url"],
                    should_stop=lambda: control.is_engaged() or _row(job_id)["state"] == "cancelled")
                _stage(job_id, "zap_passive", "completed", actor_name, tool="OWASP ZAP Docker",
                       summary={"alerts": len(alerts), "mode": "baseline/passive",
                                "note": "ZAP baseline output is retained in the scanner stage; only the authorized target was supplied."})
            except InterruptedError:
                raise EgressError("ZAP stopped by assessment control")
            except Exception as exc:
                _stage(job_id, "zap_passive", "failed", actor_name, tool="OWASP ZAP Docker",
                       error=f"{type(exc).__name__}: {exc}")
        else:
            _stage(job_id, "zap_passive", "skipped", actor_name, tool="OWASP ZAP",
                   summary={"reason": "ZAP is unavailable or disabled; set VULNEX_ENABLE_ZAP=true after reviewing worker egress."})
        nuclei_ready = config.NUCLEI_ENABLED and tool_adapters.nuclei_docker_available() and bool(config.NUCLEI_TEMPLATE_DIR)
        if nuclei_ready:
            _stage(job_id, "nuclei_templates", "running", actor_name, tool="Nuclei Docker")
            try:
                observations = tool_adapters.nuclei_docker_scan(
                    row["target_url"],
                    should_stop=lambda: control.is_engaged() or _row(job_id)["state"] == "cancelled")
                _stage(job_id, "nuclei_templates", "completed", actor_name, tool="Nuclei Docker",
                       summary={"observations": len(observations), "template_dir": config.NUCLEI_TEMPLATE_DIR,
                                "note": "Nuclei observations are retained as scanner output; only reviewed templates were executed."})
            except InterruptedError:
                raise EgressError("Nuclei stopped by assessment control")
            except Exception as exc:
                _stage(job_id, "nuclei_templates", "failed", actor_name, tool="Nuclei Docker",
                       error=f"{type(exc).__name__}: {exc}")
        else:
            reason = "Nuclei is not installed"
            if tool_adapters.nuclei_docker_available():
                reason = "Nuclei is available in Docker but disabled or no reviewed template directory is configured"
            _stage(job_id, "nuclei_templates", "skipped", actor_name, tool="Nuclei",
                   summary={"reason": reason})

        with db.tx() as c:
            c.execute("UPDATE scan_jobs SET coverage_json=?, requests_made=? WHERE id=?",
                      (json.dumps(coverage), ex.requests_made, job_id))
            _set_state(c, job_id, "done", actor_name, {"requests_and_probes": ex.requests_made})
    except EgressError as exc:
        cancelled = _row(job_id)["state"] == "cancelled"
        _close_running_stages(job_id, actor_name, "cancelled" if cancelled else "failed", str(exc))
        with db.tx() as c:
            c.execute("UPDATE scan_jobs SET coverage_json=?,requests_made=? WHERE id=?",
                      (json.dumps(coverage), ex.requests_made if ex else 0, job_id))
            if not cancelled:
                _set_state(c, job_id, "failed", actor_name, error=str(exc))
        _stage(job_id, "pipeline", "cancelled" if cancelled else "failed", actor_name, error=str(exc))
    except Exception as exc:                                     # never leave a job stuck in 'running'
        _close_running_stages(job_id, actor_name, "failed", f"{type(exc).__name__}: {exc}")
        with db.tx() as c:
            c.execute("UPDATE scan_jobs SET coverage_json=?, requests_made=? WHERE id=?",
                      (json.dumps(coverage), ex.requests_made if ex else 0, job_id))
            _set_state(c, job_id, "failed", actor_name, error=f"{type(exc).__name__}: {exc}")
        _stage(job_id, "pipeline", "failed", actor_name, error=f"{type(exc).__name__}: {exc}")


def get_job(job_id: int) -> dict:
    row = _row(job_id)
    if not row:
        raise JobError("job not found")
    d = dict(row)
    for k in ("checks_json", "approvals_json", "plan_json", "coverage_json"):
        d[k[:-5]] = json.loads(d.pop(k))
    with db.read() as c:
        stage_rows = c.execute("SELECT * FROM job_stages WHERE job_id=? ORDER BY rowid", (job_id,)).fetchall()
        asset_rows = c.execute("SELECT * FROM assets WHERE job_id=? ORDER BY hostname", (job_id,)).fetchall()
    d["stages"] = [{**dict(r), "summary": json.loads(r["summary_json"])} for r in stage_rows]
    for stage in d["stages"]:
        stage.pop("summary_json", None)
    d["assets"] = [{**dict(r), "metadata": json.loads(r["metadata_json"])} for r in asset_rows]
    for asset in d["assets"]:
        asset.pop("metadata_json", None)
    planned = [item for item in d["plan"].get("checks", []) if item.get("applicable", True)]
    selected = [item["id"] for item in planned]
    covered = {entry.get("check_id") for entry in d["coverage"]
               if entry.get("status") not in ("blocked", "skipped", "failed", "not_applicable")}
    if "nmap-network" in covered:
        covered.add("network-surface")
    d["coverage_summary"] = {
        "planned_checks": len(selected),
        "completed_checks": sum(check_id in covered for check_id in selected),
        "percent": round(100 * sum(check_id in covered for check_id in selected) / len(selected)) if selected else 0,
        "not_completed": [check_id for check_id in selected if check_id not in covered],
        "basis": "Completed selected checks / selected checks; gated optional scanners are excluded.",
    }
    return d


def list_jobs(user: dict) -> list[dict]:
    with db.read() as c:
        if user["role"] == "admin":
            rows = c.execute("SELECT id FROM scan_jobs ORDER BY id DESC").fetchall()
        else:
            rows = c.execute("SELECT id FROM scan_jobs WHERE requested_by=? ORDER BY id DESC", (user["id"],)).fetchall()
    return [get_job(r["id"]) for r in rows]

