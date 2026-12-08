"""The ONLY egress point for assessment traffic.

Every request goes through ScopeGate.check_url() (authorization, schedule, scheme, port,
host/IP scope, excluded paths, DNS answers) and is then sent to the *validated IP* (DNS pinning).
Redirects are followed manually and each hop is re-checked."""
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable
from urllib.parse import unquote, urljoin, urlsplit

from . import config, control, netguard
from .authorization import AuthRecord, host_in_domains
from .util import iso, utcnow

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}   # detection-only: no state-changing verbs
_AMBIGUOUS = re.compile(r"%2f|%5c|%00", re.I)


@dataclass
class Decision:
    allowed: bool
    code: str
    reason: str
    ips: list[str] = field(default_factory=list)


class ScopeViolation(Exception):
    def __init__(self, decision: Decision, url: str, hop: int = 0):
        super().__init__(f"{decision.code}: {decision.reason} ({url})")
        self.decision, self.url, self.hop = decision, url, hop


class EgressError(Exception):
    pass


def canonical_path(path: str) -> str:
    """Decode repeatedly, normalise slashes/dots/path-params so '/%2e%2e/payments' can't dodge exclusions."""
    p = path
    for _ in range(4):
        q = unquote(p)
        if q == p:
            break
        p = q
    p = p.replace("\\", "/")
    segs: list[str] = []
    for s in p.split("/"):
        s = s.split(";")[0]
        if s in ("", "."):
            continue
        if s == "..":
            if segs:
                segs.pop()
        else:
            segs.append(s)
    return "/" + "/".join(segs).lower()


class ScopeGate:
    def __init__(self, auth: AuthRecord, resolver: netguard.Resolver | None = None,
                 now_fn: Callable[[], datetime] = utcnow):
        self.auth, self.resolver, self.now_fn = auth, resolver or netguard.default_resolver, now_fn

    def _deny(self, code: str, reason: str) -> Decision:
        return Decision(False, code, reason)

    def _in_schedule(self) -> bool:
        sch = self.auth.scope.schedule
        if not sch:
            return True
        now = self.now_fn()
        return now.weekday() in sch.weekdays and sch.start <= now.strftime("%H:%M") <= sch.end

    def check_url(self, url: str) -> Decision:
        a = self.auth
        why = a.inactive_reason(self.now_fn())
        if why:
            return self._deny(why, f"authorization is not active ({why})")
        if not self._in_schedule():
            return self._deny("outside_schedule", "outside the approved assessment window")
        if any(ord(ch) < 33 or ch == "\\" for ch in url):
            return self._deny("malformed_url", "control characters, spaces or backslashes in URL")
        try:
            u = urlsplit(url)
            port = u.port
        except ValueError:
            return self._deny("malformed_url", "unparseable URL")
        if u.scheme not in ("http", "https"):
            return self._deny("bad_scheme", f"scheme '{u.scheme}' not allowed")
        if "@" in u.netloc:
            return self._deny("userinfo_forbidden", "credentials/userinfo in URL are not allowed")
        if not u.hostname:
            return self._deny("malformed_url", "no host")
        port = port or (443 if u.scheme == "https" else 80)
        if port not in a.scope.ports:
            return self._deny("port_not_allowed", f"port {port} is not in approved scope")
        try:
            host = netguard.normalize_host(u.hostname)
        except ValueError:
            return self._deny("malformed_url", "invalid host")

        literal = netguard.parse_ip(host)
        nets = [ipaddress.ip_network(c) for c in a.scope.cidrs]
        if literal is not None:
            if not any(literal in n for n in nets):
                return self._deny("ip_out_of_scope", f"{host} is not in approved CIDRs")
        elif not host_in_domains(host, a.scope.domains):
            return self._deny("host_out_of_scope", f"{host} is not in approved domains")

        if _AMBIGUOUS.search(u.path):
            return self._deny("ambiguous_path", "encoded slash/backslash/NUL in path")
        canon = canonical_path(u.path)
        for ex in a.scope.excluded_paths:
            if canon == ex or canon.startswith(ex + "/"):
                return self._deny("path_excluded", f"path matches excluded prefix {ex}")

        try:
            raw_ips = [str(literal)] if literal is not None else self.resolver(host)
        except OSError:
            return self._deny("dns_failure", "DNS resolution failed")
        if not raw_ips:
            return self._deny("dns_failure", "no DNS answers")
        ips: list[str] = []
        for raw in raw_ips:
            ip = netguard.parse_ip(raw)
            if ip is None:
                return self._deny("blocked_ip_class", f"unparseable DNS answer {raw}")
            klass = netguard.classify_ip(ip)
            if klass == "public":
                pass
            elif klass in ("loopback", "private") and a.lab_mode and any(ip in n for n in nets):
                pass
            else:
                return self._deny("blocked_ip_class", f"{host} resolves to {ip} ({klass})")
            ips.append(str(ip))
        return Decision(True, "ok", "in scope", ips)


@dataclass
class FetchResult:
    url: str
    final_url: str
    method: str
    status: int
    headers: dict
    raw_headers: list
    body: bytes
    truncated: bool
    captured_at: str
    redirects: list
    body_sha256: str
    evidence_hash: str

    def text(self, limit: int = 4096) -> str:
        return self.body[:limit].decode("utf-8", errors="replace")


@dataclass
class PortProbeResult:
    host: str
    port: int
    state: str
    service_hint: str
    resolved_ip: str | None


@dataclass
class TLSProbeResult:
    host: str
    port: int
    state: str
    resolved_ip: str | None
    tls_version: str | None = None
    cipher: str | None = None
    certificate_expires: str | None = None
    error: str | None = None


class ScopedExecutor:
    def __init__(self, gate: ScopeGate, *, transport=None, audit_fn=None, should_stop=None,
                 rps: float | None = None, budget: int | None = None, sleep_fn=time.sleep,
                 mono_fn=time.monotonic, job_id: int | None = None, actor: str = "system",
                 on_fetch=None, should_pause=None):
        self.gate = gate
        self.transport = transport or netguard.fetch_once
        self.audit_fn = audit_fn or (lambda action, detail: None)
        self.should_stop = should_stop or (lambda: False)
        self.rps = min(rps or gate.auth.rate_limit_rps, gate.auth.rate_limit_rps, config.MAX_RPS)
        self.budget, self.sleep, self.mono = budget, sleep_fn, mono_fn
        self.job_id, self.actor = job_id, actor
        self.on_fetch = on_fetch
        self.should_pause = should_pause or (lambda: False)
        self.requests_made = 0
        self._last = 0.0

    def _throttle(self) -> None:
        gap = 1.0 / self.rps
        wait = self._last + gap - self.mono()
        if wait > 0:
            self.sleep(wait)
        self._last = self.mono()

    def _controls(self) -> None:
        if control.KILL.is_set():
            raise EgressError("kill switch engaged")
        if self.should_stop():
            raise EgressError("job cancelled")
        if self.budget is not None and self.requests_made >= self.budget:
            raise EgressError("request budget exhausted")
        while self.should_pause():
            if control.KILL.is_set():
                raise EgressError("kill switch engaged")
            if self.should_stop():
                raise EgressError("job cancelled")
            self.sleep(0.25)

    def account_external(self, request_count: int) -> None:
        """Reserve the estimated requests for a scoped subprocess such as Nmap."""
        self._controls()
        if request_count < 0 or (self.budget is not None and self.requests_made + request_count > self.budget):
            raise EgressError("external tool request budget would be exceeded")
        self.requests_made += request_count

    def fetch(self, url: str, method: str = "GET", headers: dict | None = None,
              follow_redirects: bool = True) -> FetchResult:
        method = method.upper()
        if method not in SAFE_METHODS:
            d = Decision(False, "method_not_allowed", f"{method} is not allowed (detection-only)")
            self.audit_fn("egress.blocked", {"url": url, "code": d.code, "job": self.job_id})
            raise ScopeViolation(d, url)
        chain: list[str] = []
        current = url
        for hop in range(config.MAX_REDIRECTS + 1):
            self._controls()
            d = self.gate.check_url(current)
            if not d.allowed:
                self.audit_fn("egress.blocked", {"url": current, "code": d.code, "reason": d.reason,
                                                 "hop": hop, "job": self.job_id})
                raise ScopeViolation(d, current, hop)
            self._throttle()
            raw, last_err = None, None
            for ip in d.ips:
                try:
                    raw = self.transport(current, ip, method, headers, config.REQUEST_TIMEOUT_S,
                                         config.MAX_BODY_BYTES)
                    break
                except OSError as exc:
                    last_err = exc
            if raw is None:
                raise EgressError(f"connection failed: {last_err}")
            self.requests_made += 1
            chain.append(current)
            self.audit_fn("egress.allow", {"url": current, "ip": ip, "status": raw.status,
                                           "hop": hop, "job": self.job_id})
            hdrs = {k.lower(): v for k, v in raw.headers}
            body_sha = hashlib.sha256(raw.body).hexdigest()
            captured = iso()
            if self.on_fetch:
                hop_result = FetchResult(current, current, method, raw.status, hdrs, raw.headers, raw.body,
                                         raw.truncated, captured, [current], body_sha, body_sha)
                self.on_fetch(hop_result)
            location = next((v for k, v in raw.headers if k.lower() == "location"), None)
            if follow_redirects and raw.status in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            request = {"method": method, "url": url, "chain": chain, "resolved_ip": ip}
            ev = json.dumps({"request": request, "status": raw.status, "headers": raw.headers,
                             "body_sha256": body_sha, "captured_at": captured},
                            sort_keys=True, separators=(",", ":"))
            result = FetchResult(url, current, method, raw.status, hdrs, raw.headers, raw.body,
                                 raw.truncated, captured, chain, body_sha,
                                 hashlib.sha256(ev.encode()).hexdigest())
            return result
        raise EgressError("too many redirects")

    def probe_tcp(self, url: str) -> PortProbeResult:
        """Bounded TCP connect probe using the same scope gate, DNS pin, rate limit and budget."""
        self._controls()
        decision = self.gate.check_url(url)
        if not decision.allowed:
            self.audit_fn("egress.blocked", {"url": url, "code": decision.code, "job": self.job_id})
            raise ScopeViolation(decision, url)
        parsed = urlsplit(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._throttle()
        timeout = max(0.1, min(config.PORT_PROBE_TIMEOUT_S, config.REQUEST_TIMEOUT_S))
        state, selected_ip, uncertain = "closed", None, False
        for ip in decision.ips:
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    state, selected_ip = "open", ip
                    break
            except ConnectionRefusedError:
                continue
            except (TimeoutError, socket.timeout):
                uncertain = True
            except OSError:
                uncertain = True
        if state != "open" and uncertain:
            state = "filtered"
        self.requests_made += 1
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unidentified"
        result = PortProbeResult(parsed.hostname or "", port, state, service, selected_ip)
        self.audit_fn("egress.port_probe", {"host": result.host, "port": port, "state": state,
                                            "resolved_ip": selected_ip, "job": self.job_id})
        return result

    def probe_tls(self, url: str) -> TLSProbeResult:
        """Perform a validating TLS handshake to a scope-checked, DNS-pinned address."""
        self._controls()
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("TLS checks require an HTTPS URL")
        decision = self.gate.check_url(url)
        if not decision.allowed:
            self.audit_fn("egress.blocked", {"url": url, "code": decision.code, "job": self.job_id})
            raise ScopeViolation(decision, url)
        host = netguard.normalize_host(parsed.hostname)
        port = parsed.port or 443
        self._controls()
        self._throttle()
        ip = decision.ips[0]
        self.requests_made += 1
        try:
            raw = socket.create_connection((ip, port), timeout=config.REQUEST_TIMEOUT_S)
            with raw:
                context = ssl.create_default_context()
                with context.wrap_socket(raw, server_hostname=host) as conn:
                    cert = conn.getpeercert()
                    cipher = conn.cipher()
                    result = TLSProbeResult(host, port, "verified", ip, conn.version(),
                                            cipher[0] if cipher else None, cert.get("notAfter"), None)
        except ssl.SSLCertVerificationError as exc:
            result = TLSProbeResult(host, port, "certificate_invalid", ip, error=str(exc)[:240])
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            result = TLSProbeResult(host, port, "handshake_failed", ip,
                                    error=f"{type(exc).__name__}: {exc}"[:240])
        self.audit_fn("egress.tls", {"url": url, "ip": ip, "state": result.state, "job": self.job_id})
        return result
