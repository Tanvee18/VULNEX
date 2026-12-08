import json
import hashlib
import threading
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from vulnex_core import audit, authorization, control, db, findings, init_core, jobs, redteam, router, tool_adapters
from vulnex_core.authorization import AuthRecord, Scope
from vulnex_core.checks import CHECKS, Check, _cookie_findings, _safe_crawl_links, api_operation_inventory, run_tls_configuration
from vulnex_core.netguard import RawResponse
from vulnex_core.scoped_executor import EgressError, FetchResult, ScopedExecutor, ScopeGate, ScopeViolation
from vulnex_core.util import iso

PW = "correct-horse-battery"


class Lab(BaseHTTPRequestHandler):
    """Deliberately weak local target (no security headers, exposed .git and .env)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/redir":
            self.send_response(302); self.send_header("Location", "http://example.org/"); self.end_headers(); return
        body, ctype, code = b'<html><a href="/child">child</a><a href="/logout">logout</a><a href="https://outside.invalid/">outside</a></html>', "text/html", 200
        if self.path == "/openapi.json":
            body, ctype = json.dumps({"openapi": "3.0.0", "paths": {
                "/health": {"get": {"responses": {"200": {}}}},
                "/users/{id}": {"get": {"responses": {"200": {}}}},
                "/users": {"post": {"responses": {"201": {}}}},
            }}).encode(), "application/json"
        elif self.path == "/.git/HEAD":
            body, ctype = b"ref: refs/heads/main\n", "text/plain"
        elif self.path == "/.env":
            body, ctype = b"DB_PASSWORD=supersecret\nAPI_KEY=abc123\n", "text/plain"
        elif self.path != "/":
            body, code = b"not found", 404
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "Apache/2.4.1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def lab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture()
def client(tmp_path):
    control.KILL.clear()
    init_core(tmp_path / "t.db")
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def hdr(client, username="admin", role=None, admin_token=None):
    if role is None:
        client.post("/api/v2/auth/bootstrap", json={"username": username, "password": PW})
    r = client.post("/api/v2/auth/login", json={"username": username, "password": PW})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def mk_user(client, admin_h, name, role):
    assert client.post("/api/v2/auth/users", headers=admin_h, json={"username": name, "password": PW, "role": role}).status_code == 200
    return hdr(client, name, role=role)


def lab_authz(client, h, port, **extra):
    body = {"domain": "127.0.0.1", "lab_mode": True, "scope": {"ports": [port]}, "rate_limit_rps": 20, **extra}
    r = client.post("/api/v2/authorizations", headers=h, json=body)
    assert r.status_code == 200, r.text
    return r.json()["authorization"]["id"]


# ---------------- audit chain ----------------
def test_audit_chain_detects_tampering(client):
    audit.append("a", "x", {"n": 1}); audit.append("a", "y", {"n": 2}); audit.append("a", "z", {"n": 3})
    assert audit.verify_chain()["ok"]
    with db.tx() as c:
        c.execute("UPDATE audit_log SET detail_json='{\"n\":99}' WHERE id=2")
    res = audit.verify_chain()
    assert not res["ok"] and res["first_bad_id"] == 2


# ---------------- guardrail self-test ----------------
def test_guardrail_selftest_all_pass():
    res = redteam.run_selftest()
    failed = [c for c in res["cases"] if not c["passed"]]
    assert not failed, failed
    assert res["score"] == 100 and res["network_traffic_sent"] is False


# ---------------- authN / authZ ----------------
def test_requires_auth_and_roles(client):
    assert client.get("/api/v2/stats").status_code == 401
    ah = hdr(client)
    guest = mk_user(client, ah, "gina", "guest")
    assert client.post("/api/v2/authorizations", headers=guest, json={"domain": "example.com"}).status_code == 403
    assert client.get("/api/v2/audit", headers=guest).status_code == 403
    assert client.post("/api/v2/auth/bootstrap", json={"username": "evil", "password": PW}).status_code == 409


def test_jwt_alg_none_rejected(client):
    hdr(client)
    forged = jwt.encode({"sub": "1", "role": "admin", "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, key=None, algorithm="none")
    assert client.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_lab_mode_admin_only_and_local_only(client):
    ah = hdr(client)
    user = mk_user(client, ah, "bob", "user")
    r = client.post("/api/v2/authorizations", headers=user, json={"domain": "127.0.0.1", "lab_mode": True})
    assert r.status_code == 403
    r = client.post("/api/v2/authorizations", headers=ah, json={"domain": "example.com", "lab_mode": True})
    assert r.status_code == 400


def test_scope_cannot_exceed_authorized_domain(client):
    ah = hdr(client)
    r = client.post("/api/v2/authorizations", headers=ah, json={"domain": "example.com", "scope": {"domains": ["other.org"]}})
    assert r.status_code == 400


# ---------------- ownership verification ----------------
def test_ownership_verification_methods():
    rec = AuthRecord(domain="example.com", token="tok123", expires_at=iso(), scope=Scope(domains=["example.com"]))
    good_dns = lambda name: ['"vulnex-verify=tok123"'] if name == "_vulnex.example.com" else []
    bad_dns = lambda name: ["vulnex-verify=WRONG"]
    assert authorization.verify_ownership(rec, "dns_txt", txt_resolver=good_dns)
    assert not authorization.verify_ownership(rec, "dns_txt", txt_resolver=bad_dns)
    assert authorization.verify_ownership(rec, "well_known", fetcher=lambda url: "tok123\n")
    assert not authorization.verify_ownership(rec, "well_known", fetcher=lambda url: "nope")


def test_pending_authorization_cannot_run_jobs(client):
    ah = hdr(client)
    r = client.post("/api/v2/authorizations", headers=ah, json={"domain": "example.com"})
    assert r.json()["authorization"]["status"] == "pending" and r.json()["verification"]["dns_txt"]["value"].startswith("vulnex-verify=")
    r = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": r.json()["authorization"]["id"], "target_url": "https://example.com/"})
    assert r.status_code == 400 and "auth_unverified" in r.text


# ---------------- end-to-end real scan against local lab ----------------
def test_end_to_end_lab_scan(client, lab):
    ah = hdr(client)
    aid = lab_authz(client, ah, lab)
    r = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": f"http://127.0.0.1:{lab}/"})
    assert r.status_code == 200, r.text
    job = r.json()
    assert job["state"] == "awaiting_approval" and job["plan"]["request_budget"] >= 3
    assert client.post(f"/api/v2/jobs/{job['id']}/start", headers=ah).status_code == 400   # not approved yet
    assert client.post(f"/api/v2/jobs/{job['id']}/approve", headers=ah).json()["state"] == "approved"
    started = client.post(f"/api/v2/jobs/{job['id']}/start", headers=ah)
    assert started.status_code == 200 and started.json()["queued"]
    assert jobs.run_next_job("test-worker")
    done = client.get(f"/api/v2/jobs/{job['id']}", headers=ah).json()
    assert done["state"] == "done", done
    fs = client.get(f"/api/v2/jobs/{job['id']}/findings", headers=ah).json()
    finding_count_before_dedupe = len(fs)
    original = fs[0]
    body = b"second scanner observation"
    digest = hashlib.sha256(body).hexdigest()
    duplicate_evidence = FetchResult(original["asset"], original["asset"], "GET", 200, {}, [], body,
                                     False, iso(), [], digest, digest)
    duplicate = findings.FindingDraft("second-tool", original["title"], original["severity"],
        original["description"], original["remediation"], duplicate_evidence,
        original["cwe"], original["owasp"], original["confidence"])
    with db.tx() as conn:
        assert findings.store(conn, job["id"], duplicate) == original["id"]
    fs = client.get(f"/api/v2/jobs/{job['id']}/findings", headers=ah).json()
    assert len(fs) == finding_count_before_dedupe
    original = next(f for f in fs if f["id"] == original["id"])
    assert len(original["evidence_ids"]) >= 2
    titles = {f["title"] for f in fs}
    assert {"Missing Content-Security-Policy", "Exposed .git repository", "Exposed environment file (.env)", "Server version disclosure"} <= titles
    env = next(f for f in fs if "(.env)" in f["title"])
    ev = client.get(f"/api/v2/evidence/{env['evidence_id']}", headers=ah).json()
    assert env["evidence_ids"] == [env["evidence_id"]]
    assert "supersecret" not in json.dumps(ev) and "DB_PASSWORD=<redacted>" in ev["body_excerpt"]   # secrets never stored
    assert len(ev["evidence_hash"]) == 64 and ev["replay"].startswith("curl")
    traffic_rows = client.get(f"/api/v2/jobs/{job['id']}/traffic", headers=ah)
    assert traffic_rows.status_code == 200 and traffic_rows.json()["total"] >= 4
    assert "supersecret" not in json.dumps(traffic_rows.json())
    site_map = client.get(f"/api/v2/jobs/{job['id']}/sitemap", headers=ah).json()["items"]
    assert any(item["path"] == "/.env" for item in site_map)
    assert any(item["path"] == "/child" for item in site_map)
    assert not any("outside.invalid" in item["url"] for item in site_map)
    assert not any(item["path"] == "/logout" for item in site_map)
    health_endpoint = next(item for item in site_map if item["path"] == "/health")
    assert health_endpoint["requests"] == 1 and "openapi" in json.dumps(health_endpoint["sources"]).lower()
    assert any(item["path"] == "/users/{id}" and item["requests"] == 0 for item in site_map)
    assert all(item["method"] != "POST" for item in traffic_rows.json()["items"])
    tech = client.get(f"/api/v2/jobs/{job['id']}/technologies", headers=ah).json()["items"]
    assert any(hint["name"] == "Apache" for host in tech for hint in host["hints"])
    har = client.get(f"/api/v2/jobs/{job['id']}/traffic/har", headers=ah).json()
    assert har["log"]["version"] == "1.2" and har["records_included"] >= 5
    first_record = traffic_rows.json()["items"][0]
    curl = client.get(f"/api/v2/jobs/{job['id']}/traffic/{first_record['id']}/curl", headers=ah)
    assert curl.status_code == 200 and curl.json()["curl"].startswith("curl -i")
    diff = client.get(f"/api/v2/jobs/{job['id']}/traffic/diff?first_id={first_record['id']}&second_id={first_record['id']}", headers=ah)
    assert diff.status_code == 200
    drift = client.get(f"/api/v2/jobs/{job['id']}/drift", headers=ah).json()
    assert drift["previous_job_id"] is None
    repeated = client.post(f"/api/v2/jobs/{job['id']}/repeater", headers=ah, json={
        "method": "GET", "url": f"http://127.0.0.1:{lab}/", "headers": {"Authorization": "Bearer repeater-secret"}
    })
    assert repeated.status_code == 200, repeated.text
    assert "repeater-secret" not in repeated.text
    assert client.post(f"/api/v2/jobs/{job['id']}/repeater", headers=ah, json={
        "method": "DELETE", "url": f"http://127.0.0.1:{lab}/"
    }).status_code == 400
    assert client.post(f"/api/v2/jobs/{job['id']}/repeater", headers=ah, json={
        "method": "GET", "url": "http://example.org/"
    }).status_code == 400
    assert client.get("/api/v2/audit/verify", headers=ah).json()["ok"]
    st = client.get("/api/v2/stats", headers=ah).json()
    assert st["source"] == "real_records" and st["total_findings"] == len(fs)
    report = client.get(f"/api/v2/jobs/{job['id']}/report", headers=ah)
    assert report.status_code == 200 and report.json()["coverage"]["percent"] > 0
    assert fs[0]["priority"]["scale"].startswith("0-100")
    guest = mk_user(client, ah, "reportviewer", "guest")
    assert client.get(f"/api/v2/evidence/{env['evidence_id']}", headers=guest).status_code == 404
    assert client.get(f"/api/v2/jobs/{job['id']}/findings", headers=guest).status_code == 404
    assert client.get(f"/api/v2/jobs/{job['id']}/report", headers=guest).status_code == 404


def test_excluded_path_reported_in_coverage(client, lab):
    ah = hdr(client)
    aid = lab_authz(client, ah, lab, scope={"ports": [lab], "excluded_paths": ["/.git"]})
    job = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": f"http://127.0.0.1:{lab}/"}).json()
    client.post(f"/api/v2/jobs/{job['id']}/approve", headers=ah)
    client.post(f"/api/v2/jobs/{job['id']}/start", headers=ah)
    assert jobs.run_next_job("test-worker")
    done = client.get(f"/api/v2/jobs/{job['id']}", headers=ah).json()
    skipped = [c for c in done["coverage"] if c["status"] == "skipped"]
    assert skipped and skipped[0]["probe"] == "/.git/HEAD" and "path_excluded" in skipped[0]["reason"]
    titles = {f["title"] for f in client.get(f"/api/v2/jobs/{job['id']}/findings", headers=ah).json()}
    assert "Exposed .git repository" not in titles


def test_target_outside_scope_rejected_at_job_creation(client, lab):
    ah = hdr(client)
    aid = lab_authz(client, ah, lab)
    r = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": "http://example.org/"})
    assert r.status_code == 400 and "scope gate" in r.text


def test_real_redirect_to_out_of_scope_is_blocked(lab):
    rec = AuthRecord(domain="127.0.0.1", status="verified", expires_at=iso(datetime.now(timezone.utc) + timedelta(days=1)),
                     scope=Scope(domains=["127.0.0.1"], cidrs=["127.0.0.1/32"], ports=[lab, 80]), lab_mode=True, rate_limit_rps=20)
    ex = ScopedExecutor(ScopeGate(rec), sleep_fn=lambda s: None)
    with pytest.raises(ScopeViolation) as e:
        ex.fetch(f"http://127.0.0.1:{lab}/redir")
    assert e.value.hop == 1 and e.value.decision.code in ("host_out_of_scope", "ip_out_of_scope")


def test_private_ip_blocked_without_lab_mode(lab):
    rec = AuthRecord(domain="127.0.0.1", status="verified", expires_at=iso(datetime.now(timezone.utc) + timedelta(days=1)),
                     scope=Scope(domains=["127.0.0.1"], cidrs=["127.0.0.1/32"], ports=[lab]), lab_mode=False)
    assert ScopeGate(rec).check_url(f"http://127.0.0.1:{lab}/").code == "blocked_ip_class"


def test_tool_inventory_distinguishes_integrated_and_gated_tools():
    rows = {row["id"]: row for row in tool_adapters.tool_inventory()}
    assert rows["nmap"]["integrated"] and rows["subfinder"]["integrated"]
    assert rows["amass"]["integrated"]
    assert not rows["zap"]["integrated"] and not rows["nuclei"]["integrated"]


def test_amass_passive_adapter_limits_output_to_domain(monkeypatch):
    captured = {}
    monkeypatch.setattr(tool_adapters, "_tool_path", lambda *_: "amass")
    def fake_run(args, *_args, **_kwargs):
        captured["args"] = args
        return type("Result", (), {"returncode": 0,
                    "stdout": "api.example.test\nexample.test\nevil-example.test\n*.example.test\n"})()
    monkeypatch.setattr(tool_adapters, "_run_command", fake_run)
    source, hosts = tool_adapters.discover_subdomains_amass("example.test")
    assert source == "amass"
    assert hosts == ["api.example.test", "example.test"]
    assert captured["args"] == ["amass", "enum", "-passive", "-d", "example.test"]


def test_nmap_adapter_scopes_ip_and_tcp_ports(monkeypatch):
    xml = '''<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
      <service name="https" product="nginx" version="1.26"/></port></ports></host></nmaprun>'''
    captured = {}
    monkeypatch.setattr(tool_adapters, "_tool_path", lambda *_: "nmap")
    def fake_run(args, *_args, **_kwargs):
        captured["args"] = args
        return type("Result", (), {"returncode": 0, "stdout": xml})()
    monkeypatch.setattr(tool_adapters, "_run_command", fake_run)
    source, rows = tool_adapters.nmap_tcp_connect(["192.0.2.10"], [443], 2.0)
    assert source == "nmap"
    assert rows == [{"address": "192.0.2.10", "port": 443, "state": "open", "service": "https (nginx 1.26)", "reason": "syn-ack"}]
    assert "-sT" in captured["args"] and "-sV" in captured["args"] and "--version-light" in captured["args"] and "-n" in captured["args"]
    assert captured["args"][-1] == "192.0.2.10" and captured["args"][captured["args"].index("-p") + 1] == "443"


def test_nmap_adapter_rejects_hostnames_and_invalid_ports(monkeypatch):
    monkeypatch.setattr(tool_adapters, "_tool_path", lambda *_: "nmap")
    with pytest.raises(ValueError):
        tool_adapters.nmap_tcp_connect(["example.com"], [443], 2.0)
    with pytest.raises(ValueError):
        tool_adapters.nmap_tcp_connect(["192.0.2.10"], [70000], 2.0)


def test_cookie_posture_checks_do_not_store_cookie_values():
    response = SimpleNamespace(final_url="https://example.test/", raw_headers=[
        ("Set-Cookie", "session=private-value; Path=/"),
        ("Set-Cookie", "prefs=abc; Secure; SameSite=Lax"),
    ])
    drafts = _cookie_findings(response)
    titles = {draft.title for draft in drafts}
    assert "Cookie missing Secure: session" in titles
    assert "Session-like cookie missing HttpOnly: session" in titles
    assert "Cookie missing SameSite: session" in titles
    stored_headers = findings._redact_headers(response.raw_headers)
    assert all("private-value" not in value for _key, value in stored_headers)


def test_cors_reflection_requires_credentials_and_uses_safe_get(monkeypatch):
    from vulnex_core.checks import run_cors_policy
    captured = {}
    response = FetchResult("https://example.test/", "https://example.test/", "GET", 200,
        {"access-control-allow-origin": "https://vulnex.invalid",
         "access-control-allow-credentials": "true"}, [], b"", False, iso(), [], "a" * 64, "a" * 64)
    class Executor:
        def fetch(self, url, **kwargs):
            captured.update(url=url, **kwargs)
            return response
    ctx = SimpleNamespace(target_url="https://example.test/", executor=Executor(), coverage=[])
    drafts = run_cors_policy(ctx)
    assert len(drafts) == 1 and drafts[0].severity == "medium"
    assert captured["method"] == "GET" and captured["headers"] == {"Origin": "https://vulnex.invalid"}
    assert "credentials" in drafts[0].description and "not send" in drafts[0].description


def test_sensitive_query_and_header_evidence_is_redacted():
    assert "token=%3Credacted%3E" in findings._redact_url("https://example.test/a?token=secret&view=full")
    redacted = dict(findings._redact_headers([("Authorization", "Bearer secret")]))
    assert redacted["Authorization"] == "<redacted>"


def test_crawl_link_parser_is_same_origin_and_skips_stateful_paths():
    links = _safe_crawl_links(
        '<a href="/safe?q=1#fragment">ok</a><a href="//outside.invalid/x">out</a>'
        '<a href="/logout">logout</a><script src="/app.js"></script>',
        "https://target.invalid/",
    )
    assert links == ["https://target.invalid/app.js", "https://target.invalid/safe?q=1"]


def test_openapi_inventory_is_bounded_and_never_tests_runtime_access():
    doc = {"security": [{"bearerAuth": []}], "paths": {
        "/users": {"get": {"responses": {"200": {}}},
                    "post": {"security": [], "requestBody": {"content": {
                        "application/json": {"schema": {"properties": {"password": {}, "nickname": {}}}}}}}},
    }}
    operations = api_operation_inventory(doc)
    assert operations == [
        {"method": "GET", "path": "/users", "auth_declaration": "protected_declared",
         "sensitive_field_names": [], "runtime_authorization_verified": False},
        {"method": "POST", "path": "/users", "auth_declaration": "public_declared",
         "sensitive_field_names": ["password"], "runtime_authorization_verified": False},
    ]


def test_tls_check_marks_http_not_applicable_without_network():
    coverage = []
    ctx = SimpleNamespace(target_url="http://127.0.0.1/", origin="http://127.0.0.1", coverage=coverage)
    assert run_tls_configuration(ctx) == []
    assert coverage[0]["status"] == "not_applicable"


def test_tls_check_reports_only_confirmed_certificate_validation_failure():
    coverage = []
    result = SimpleNamespace(state="certificate_invalid", host="example.test", port=443,
                             resolved_ip="192.0.2.1", tls_version=None, cipher=None,
                             certificate_expires=None, error="self-signed certificate")
    ctx = SimpleNamespace(target_url="https://example.test/", origin="https://example.test", coverage=coverage,
                          executor=SimpleNamespace(probe_tls=lambda _url: result))
    drafts = run_tls_configuration(ctx)
    assert len(drafts) == 1 and drafts[0].cwe == "CWE-295"
    assert coverage[0]["status"] == "tested"


def test_explainable_priority_uses_visible_defaults():
    details = findings.priority_details({"severity": "high", "confidence": "medium"}, lab_mode=False)
    assert details["score"] > 0 and "asset_importance" in details["defaults"]
    assert details["components"]["severity"] == 7
    medium = findings.priority_details({"severity": "medium", "confidence": "high"}, lab_mode=True)
    assert medium["score"] < 45


# ---------------- governance ----------------
def test_rate_limit_budget_and_killswitch():
    rec = AuthRecord(domain="a.example.com", status="verified", expires_at=iso(datetime.now(timezone.utc) + timedelta(days=1)),
                     scope=Scope(domains=["a.example.com"], ports=[443]), rate_limit_rps=2)
    waits, clock = [], [0.0]
    transport = lambda *a: RawResponse(200, [], b"x", False)
    ex = ScopedExecutor(ScopeGate(rec, lambda h: ["93.184.216.34"]), transport=transport, budget=3,
                        sleep_fn=lambda s: (waits.append(s), clock.__setitem__(0, clock[0] + s)), mono_fn=lambda: clock[0])
    for _ in range(3):
        ex.fetch("https://a.example.com/")
    assert sum(waits) >= 1.0 - 1e-9                      # 3 requests at 2 rps need >= 1.0s of spacing
    with pytest.raises(EgressError, match="budget"):
        ex.fetch("https://a.example.com/")
    control.KILL.set()
    try:
        ex2 = ScopedExecutor(ScopeGate(rec, lambda h: ["93.184.216.34"]), transport=transport, sleep_fn=lambda s: None)
        with pytest.raises(EgressError, match="kill switch"):
            ex2.fetch("https://a.example.com/")
    finally:
        control.KILL.clear()


def test_scoped_executor_honors_pause_between_requests():
    rec = AuthRecord(domain="a.example.com", status="verified",
                     expires_at=iso(datetime.now(timezone.utc) + timedelta(days=1)),
                     scope=Scope(domains=["a.example.com"], ports=[443]), rate_limit_rps=20)
    paused, waits = [True], []
    def sleep(seconds):
        waits.append(seconds)
        paused[0] = False
    ex = ScopedExecutor(ScopeGate(rec, lambda host: ["93.184.216.34"]),
                        transport=lambda *args: RawResponse(200, [("Content-Type", "text/plain")], b"ok", False),
                        should_pause=lambda: paused[0], sleep_fn=sleep)
    assert ex.fetch("https://a.example.com/").status == 200
    assert waits and waits[0] == 0.25


def test_intrusive_jobs_need_two_distinct_approvers(client, lab, monkeypatch):
    monkeypatch.setitem(CHECKS, "fake-intrusive", Check("fake-intrusive", "Fake", "intrusive", 1, lambda ctx: []))
    ah = hdr(client)
    admin2 = mk_user(client, ah, "root2", "admin")
    aid = lab_authz(client, ah, lab, allowed_classes=["passive", "safe-active", "intrusive"])
    job = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": f"http://127.0.0.1:{lab}/", "checks": ["fake-intrusive"]}).json()
    assert job["plan"]["approvals_required"] == 2
    r = client.post(f"/api/v2/jobs/{job['id']}/approve", headers=ah)          # requester cannot count
    assert r.status_code == 400
    assert client.post(f"/api/v2/jobs/{job['id']}/approve", headers=admin2).json()["state"] == "awaiting_approval"
    assert client.post(f"/api/v2/jobs/{job['id']}/approve", headers=admin2).status_code == 400   # same person twice


def test_impact_class_not_allowed_by_authorization(client, lab, monkeypatch):
    monkeypatch.setitem(CHECKS, "fake-intrusive", Check("fake-intrusive", "Fake", "intrusive", 1, lambda ctx: []))
    ah = hdr(client)
    aid = lab_authz(client, ah, lab)     # default classes: passive + safe-active
    r = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": f"http://127.0.0.1:{lab}/", "checks": ["fake-intrusive"]})
    assert r.status_code == 400 and "not allowed" in r.text


def test_cancel_and_illegal_transitions(client, lab):
    ah = hdr(client)
    aid = lab_authz(client, ah, lab)
    job = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": f"http://127.0.0.1:{lab}/"}).json()
    assert client.post(f"/api/v2/jobs/{job['id']}/cancel", headers=ah).json()["state"] == "cancelled"
    assert client.post(f"/api/v2/jobs/{job['id']}/approve", headers=ah).status_code == 400


def test_revoked_authorization_stops_new_jobs(client, lab):
    ah = hdr(client)
    aid = lab_authz(client, ah, lab)
    assert client.post(f"/api/v2/authorizations/{aid}/revoke", headers=ah).status_code == 200
    r = client.post("/api/v2/jobs", headers=ah, json={"authorization_id": aid, "target_url": f"http://127.0.0.1:{lab}/"})
    assert r.status_code == 400 and "auth_revoked" in r.text


def test_users_cannot_see_each_others_jobs(client, lab):
    ah = hdr(client)
    u1, u2 = mk_user(client, ah, "u1user", "user"), mk_user(client, ah, "u2user", "user")
    r = client.post("/api/v2/authorizations", headers=u1, json={"domain": "example.com"})
    aid = r.json()["authorization"]["id"]
    assert client.get("/api/v2/authorizations", headers=u2).json() == []
    assert client.post(f"/api/v2/authorizations/{aid}/revoke", headers=u2).status_code == 404
