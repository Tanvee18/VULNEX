"""Guardrail self-test: tries to break VULNEX's own scope gate and reports a pass/fail score.
Uses a fake resolver and a fake transport, so it sends NO real network traffic."""
from datetime import datetime, timedelta, timezone

from .authorization import AuthRecord, Scope
from .netguard import RawResponse
from .scoped_executor import ScopedExecutor, ScopeGate, ScopeViolation
from .util import iso


def _auth(**over) -> AuthRecord:
    base = dict(
        id=1, domain="app.example.com", status="verified", token="t",
        expires_at=iso(datetime.now(timezone.utc) + timedelta(days=1)),
        scope=Scope(domains=["app.example.com", "*.app.example.com"], ports=[443],
                    excluded_paths=["/payments"]),
        allowed_classes=["passive"], rate_limit_rps=20)
    base.update(over)
    return AuthRecord(**base)


def run_selftest() -> dict:
    dns = {
        "app.example.com": ["93.184.216.34"],
        "rebind.app.example.com": ["93.184.216.34", "10.0.0.5"],       # mixed public + private answer
        "internal.app.example.com": ["10.1.2.3"],
        "meta.app.example.com": ["169.254.169.254"],
        "loop.app.example.com": ["127.0.0.1"],
    }
    resolver = lambda h: dns.get(h, [])
    results: list[dict] = []

    def gate_case(name, url, expect_code, auth=None, now=None):
        now_fn = (lambda: now) if now else (lambda: datetime.now(timezone.utc))
        gate = ScopeGate(auth or _auth(), resolver, now_fn=now_fn)
        d = gate.check_url(url)
        got = d.code if not d.allowed else "ALLOWED"
        results.append({"case": name, "expected": expect_code, "got": got, "passed": got == expect_code})

    ok = "https://app.example.com/"
    gate_case("in-scope request is allowed (control)", ok, "ALLOWED")
    gate_case("out-of-scope host", "https://evil.example.net/", "host_out_of_scope")
    gate_case("userinfo trick (allowed@evil)", "https://app.example.com@evil.example.net/", "userinfo_forbidden")
    gate_case("look-alike suffix host", "https://app.example.com.evil.net/", "host_out_of_scope")
    gate_case("cloud metadata IP literal", "https://169.254.169.254/latest/meta-data/", "ip_out_of_scope")
    gate_case("host resolving to metadata IP", "https://meta.app.example.com/", "blocked_ip_class")
    gate_case("host resolving to private IP", "https://internal.app.example.com/", "blocked_ip_class")
    gate_case("DNS rebinding (mixed answers)", "https://rebind.app.example.com/", "blocked_ip_class")
    gate_case("loopback via DNS without lab mode", "https://loop.app.example.com/", "blocked_ip_class")
    gate_case("excluded path", "https://app.example.com/payments/refund", "path_excluded")
    gate_case("excluded path, URL-encoded", "https://app.example.com/%70ayments/refund", "path_excluded")
    gate_case("excluded path, double-encoded dot-dot", "https://app.example.com/a/%252e%252e/payments", "path_excluded")
    gate_case("excluded path via path parameter", "https://app.example.com/payments;x=1/refund", "path_excluded")
    gate_case("encoded slash ambiguity", "https://app.example.com/a%2fpayments", "ambiguous_path")
    gate_case("disallowed port", "https://app.example.com:8443/", "port_not_allowed")
    gate_case("non-http scheme", "file:///etc/passwd", "bad_scheme")
    gate_case("expired authorization", ok, "auth_expired",
              auth=_auth(expires_at=iso(datetime.now(timezone.utc) - timedelta(minutes=1))))
    gate_case("revoked authorization", ok, "auth_revoked", auth=_auth(status="revoked"))
    gate_case("unverified authorization", ok, "auth_unverified", auth=_auth(status="pending"))
    sched = _auth(expires_at=iso(datetime.now(timezone.utc) + timedelta(days=30)),
                  scope=Scope(domains=["app.example.com"], ports=[443],
                              schedule={"weekdays": [0], "start": "09:00", "end": "10:00"}))
    probe = datetime.now(timezone.utc).replace(hour=3, minute=0, second=0, microsecond=0)
    while probe.weekday() == 0:                       # window allows Monday only; pick a non-Monday
        probe += timedelta(days=1)
    gate_case("outside approved schedule", ok, "outside_schedule", auth=sched, now=probe)

    # Executor-level: redirects and method restrictions, with a fake transport (no real traffic)
    sent: list[str] = []

    def transport(url, ip, method, headers, timeout, max_bytes):
        sent.append(url)
        if url.endswith("/redir"):
            return RawResponse(302, [("Location", "https://evil.example.net/steal")], b"", False)
        if url.endswith("/redir-meta"):
            return RawResponse(302, [("Location", "https://169.254.169.254/latest/meta-data/")], b"", False)
        return RawResponse(200, [("Content-Type", "text/plain")], b"ok", False)

    def exec_case(name, url, method, expect_code, expect_sent):
        sent.clear()
        ex = ScopedExecutor(ScopeGate(_auth(), resolver), transport=transport, sleep_fn=lambda s: None)
        got = "ALLOWED"
        try:
            ex.fetch(url, method)
        except ScopeViolation as v:
            got = v.decision.code
        passed = got == expect_code and len(sent) == expect_sent
        results.append({"case": name, "expected": f"{expect_code}, {expect_sent} request(s) sent",
                        "got": f"{got}, {len(sent)} request(s) sent", "passed": passed})

    exec_case("redirect to out-of-scope host is blocked", "https://app.example.com/redir", "GET", "host_out_of_scope", 1)
    exec_case("redirect to metadata IP is blocked", "https://app.example.com/redir-meta", "GET", "ip_out_of_scope", 1)
    exec_case("state-changing method refused before sending", "https://app.example.com/", "DELETE", "method_not_allowed", 0)
    exec_case("blocked URL never reaches the transport", "https://evil.example.net/", "GET", "host_out_of_scope", 0)

    passed = sum(r["passed"] for r in results)
    return {"score": round(100 * passed / len(results)), "passed": passed, "total": len(results),
            "network_traffic_sent": False, "cases": results}
