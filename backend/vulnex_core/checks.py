"""Built-in detection-only checks. Each uses ONLY the ScopedExecutor (GET/HEAD)."""
import re
import json
import hashlib
from html.parser import HTMLParser
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urldefrag, urljoin, urlsplit

from . import config
from .findings import FindingDraft
from .scoped_executor import EgressError, FetchResult, ScopedExecutor, ScopeViolation
from .util import iso
from .validation import run_lab_validation

# CORS probe origins — read from config so VULNEX_CORS_PROBE_ORIGINS env var is respected
CORS_PROBE_ORIGINS = config.CORS_PROBE_ORIGINS


@dataclass
class CheckContext:
    executor: ScopedExecutor
    target_url: str
    coverage: list = field(default_factory=list)   # "coverage honesty" entries

    @property
    def origin(self) -> str:
        u = urlsplit(self.target_url)
        return f"{u.scheme}://{u.netloc}"


@dataclass
class Check:
    id: str
    title: str
    impact: str          # passive | safe-active | intrusive
    est_requests: int
    run: Callable[[CheckContext], list[FindingDraft]]


_HEADER_RULES = [
    ("content-security-policy", "Missing Content-Security-Policy", "medium", "CWE-693",
     "Add a restrictive Content-Security-Policy header (start in report-only mode, then enforce)."),
    ("x-content-type-options", "Missing X-Content-Type-Options", "low", "CWE-693",
     "Send 'X-Content-Type-Options: nosniff' on all responses."),
    ("referrer-policy", "Missing Referrer-Policy", "low", "CWE-200",
     "Send 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter)."),
]
_SESSION_COOKIE = re.compile(r"(?:session|auth|token|jwt|sid)", re.I)


def _cookie_findings(res) -> list[FindingDraft]:
    drafts = []
    is_https = res.final_url.lower().startswith("https://")
    for key, raw in res.raw_headers:
        if str(key).lower() != "set-cookie":
            continue
        parts = str(raw).split(";")
        name = parts[0].split("=", 1)[0].strip()[:80]
        if not name:
            continue
        attrs = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
        if is_https and "secure" not in attrs:
            drafts.append(FindingDraft("security-headers", f"Cookie missing Secure: {name}",
                "medium" if _SESSION_COOKIE.search(name) else "low",
                f"HTTPS response from {res.final_url} sets cookie '{name}' without the Secure attribute.",
                "Add the Secure attribute to cookies served over HTTPS.", res,
                "CWE-614", "A05:2021 Security Misconfiguration", "medium", excerpt_override=""))
        if _SESSION_COOKIE.search(name) and "httponly" not in attrs:
            drafts.append(FindingDraft("security-headers", f"Session-like cookie missing HttpOnly: {name}",
                "medium", f"Cookie '{name}' appears session-related but lacks HttpOnly.",
                "Set HttpOnly on authentication and session cookies unless client-side script access is required.",
                res, "CWE-1004", "A05:2021 Security Misconfiguration", "medium", excerpt_override=""))
        if not any(attr == "samesite" for attr in attrs):
            drafts.append(FindingDraft("security-headers", f"Cookie missing SameSite: {name}", "low",
                f"Cookie '{name}' does not declare a SameSite policy.",
                "Choose an explicit SameSite policy appropriate to the cookie's cross-site use.",
                res, "CWE-1275", "A05:2021 Security Misconfiguration", "low", excerpt_override=""))
    return drafts


def run_security_headers(ctx: CheckContext) -> list[FindingDraft]:
    res = ctx.executor.fetch(ctx.target_url)
    h, drafts = res.headers, _cookie_findings(res)
    owasp = "A05:2021 Security Misconfiguration"
    for header, title, sev, cwe, fix in _HEADER_RULES:
        if header not in h:
            drafts.append(FindingDraft("security-headers", title, sev,
                f"The response from {res.final_url} did not include '{header}'. Other pages may differ.",
                fix, res, cwe, owasp, excerpt_override=""))
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        drafts.append(FindingDraft("security-headers", "Missing clickjacking protection", "medium", 
            f"Neither X-Frame-Options nor CSP frame-ancestors was present at {res.final_url}.",
            "Add 'Content-Security-Policy: frame-ancestors 'none'' (or 'self') or X-Frame-Options.",
            res, "CWE-1021", owasp, excerpt_override=""))
    if res.final_url.startswith("https://") and "strict-transport-security" not in h:
        drafts.append(FindingDraft("security-headers", "Missing Strict-Transport-Security", "medium",
            f"HTTPS response from {res.final_url} had no HSTS header.",
            "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' once HTTPS is stable.",
            res, "CWE-319", owasp, excerpt_override=""))
    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        drafts.append(FindingDraft("security-headers", "Server version disclosure", "info",
            f"The Server header reveals version information: '{server}'.",
            "Suppress or genericise the Server header at the web server / reverse proxy.",
            res, "CWE-200", owasp, excerpt_override=""))
    return drafts


def _redact_env(text: str) -> str:
    keys = re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", text, re.M)
    return "\n".join(f"{k}=<redacted>" for k in keys[:20])


def _has_archive_magic(result) -> bool:
    body = result.body[:8]
    path = urlsplit(result.final_url).path.lower()
    if path.endswith(".zip"):
        return result.status == 200 and body.startswith(b"PK\x03\x04")
    if path.endswith((".tar.gz", ".tgz")):
        return result.status == 200 and body.startswith(b"\x1f\x8b")
    return False


def run_exposed_files(ctx: CheckContext) -> list[FindingDraft]:
    drafts = []
    probes = [
        ("/.git/HEAD", lambda r: r.status == 200 and r.text(64).startswith("ref:"),
         "Exposed .git repository", "high", "CWE-527", None,
         "Block access to dot-directories at the web server and remove .git from deploy artifacts."),
        ("/.git/config", lambda r: r.status == 200 and re.search(r"\[(?:core|remote|branch)", r.text(2048), re.I),
         "Exposed Git configuration", "high", "CWE-527", lambda _text: "",
         "Deny access to .git metadata and remove repository files from deployed web roots."),
        ("/.env", lambda r: r.status == 200 and re.search(r"^[A-Z][A-Z0-9_]{2,}=", r.text(2048), re.M)
         and "html" not in r.headers.get("content-type", ""),
         "Exposed environment file (.env)", "high", "CWE-538", _redact_env,
         "Remove .env from the web root, deny dotfiles, and rotate any credentials it contained."),
        ("/.DS_Store", lambda r: r.status == 200 and r.body.startswith(b"Bud1"),
         "Exposed macOS directory metadata", "low", "CWE-200", lambda _text: "",
         "Remove .DS_Store files from public deployments and block hidden metadata files."),
        ("/backup.zip", _has_archive_magic, "Exposed ZIP backup archive", "high", "CWE-530", lambda _text: "",
         "Remove backup archives from the web root and store backups outside public paths."),
        ("/backup.tar.gz", _has_archive_magic, "Exposed compressed backup archive", "high", "CWE-530", lambda _text: "",
         "Remove backup archives from the web root and store backups outside public paths."),
        ("/backup.sql", lambda r: r.status == 200 and bool(re.search(r"(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump)", r.text(2048))),
         "Exposed SQL backup", "high", "CWE-530", lambda _text: "",
         "Remove database dumps from public deployments and rotate any exposed credentials."),
        ("/config.php~", lambda r: r.status == 200 and "<?php" in r.text(2048),
         "Exposed PHP editor backup", "high", "CWE-530", lambda _text: "",
         "Remove editor backup files and deny backup suffixes at the web server."),
        ("/wp-config.php.bak", lambda r: r.status == 200 and bool(re.search(r"DB_(?:NAME|USER|PASSWORD)", r.text(2048))),
         "Exposed WordPress configuration backup", "high", "CWE-538", lambda _text: "",
         "Remove the configuration backup and rotate database credentials."),
        ("/appsettings.json", lambda r: r.status == 200 and bool(re.search(r"(?i)(password|connectionstrings|clientsecret)", r.text(2048))),
         "Exposed application settings", "high", "CWE-538", lambda _text: "",
         "Move deployment settings outside the public web root and rotate exposed secrets."),
        ("/server-status", lambda r: r.status == 200 and "Apache Server Status" in r.text(2048),
         "Exposed server status page", "medium", "CWE-200", lambda _text: "",
         "Restrict server-status pages to a trusted management network."),
    ]
    for path, matcher, title, sev, cwe, redactor, fix in probes:
        try:
            res = ctx.executor.fetch(ctx.origin + path, follow_redirects=False)
        except ScopeViolation as v:
            ctx.coverage.append({"check_id": "exposed-files", "probe": path, "status": "skipped",
                                 "reason": f"blocked by scope gate: {v.decision.code}"})
            continue
        ctx.coverage.append({"check_id": "exposed-files", "probe": path, "status": "tested", "reason": ""})
        if matcher(res):
            excerpt = redactor(res.text(2048)) if redactor else None
            drafts.append(FindingDraft("exposed-files", title, sev,
                f"{ctx.origin + path} returned HTTP 200 with content matching a sensitive file signature.",
                fix, res, cwe, "A05:2021 Security Misconfiguration", "high", excerpt))
    return drafts


def run_network_surface(ctx: CheckContext) -> list[FindingDraft]:
    """Connect to each explicitly authorized TCP port; never sends an application payload."""
    target = urlsplit(ctx.target_url)
    host = target.hostname or ""
    authority = f"[{host}]" if ":" in host else host
    for port in ctx.executor.gate.auth.scope.ports:
        probe_url = f"{target.scheme}://{authority}:{port}/"
        try:
            result = ctx.executor.probe_tcp(probe_url)
            if result.state == "open":
                reason = f"TCP connection accepted; service hint: {result.service_hint}; pinned address: {result.resolved_ip}."
            elif result.state == "closed":
                reason = "Connection was refused by the target."
            else:
                reason = "No response within the configured timeout or connection failed; the port may be filtered."
            ctx.coverage.append({"check_id": "network-surface", "probe": f"tcp/{port}",
                                 "status": result.state, "reason": reason})
        except ScopeViolation as exc:
            ctx.coverage.append({"check_id": "network-surface", "probe": f"tcp/{port}",
                                 "status": "blocked", "reason": exc.decision.code})
        except EgressError:
            raise
    return []


def run_api_spec_discovery(ctx: CheckContext) -> list[FindingDraft]:
    """Fetch a small, configurable set of common API-schema paths with scoped GETs only."""
    found = 0
    for path in config.API_SPEC_PATHS:
        url = ctx.origin + path
        try:
            response = ctx.executor.fetch(url, follow_redirects=False)
        except ScopeViolation as exc:
            ctx.coverage.append({"check_id": "api-spec-discovery", "probe": path,
                                 "status": "blocked", "reason": exc.decision.code})
            continue
        if response.status != 200:
            ctx.coverage.append({"check_id": "api-spec-discovery", "probe": path,
                                 "status": "not-found", "reason": f"HTTP {response.status}"})
            continue
        try:
            document = json.loads(response.body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            document = None
        if not isinstance(document, dict) or not (document.get("openapi") or document.get("swagger")):
            ctx.coverage.append({"check_id": "api-spec-discovery", "probe": path,
                                 "status": "not-a-spec", "reason": "HTTP 200 response was not an OpenAPI/Swagger document"})
            continue
        operations = api_operation_inventory(document)
        endpoint_count = len(operations)
        servers = document.get("servers") if isinstance(document.get("servers"), list) else []
        external_servers = []
        for server in servers:
            if isinstance(server, dict) and isinstance(server.get("url"), str):
                external_servers.append(server["url"])
        found += 1
        ctx.coverage.append({"check_id": "api-spec-discovery", "probe": path,
                             "status": "found", "reason": f"OpenAPI/Swagger schema; {endpoint_count} path(s)",
                             "endpoint_count": endpoint_count, "operations": operations,
                             "declared_servers_untrusted": external_servers})
        for operation in operations:
            op_path = operation.get("path", "")
            if "{" in op_path and operation.get("auth_declaration") in {"public_declared", "not_declared"}:
                drafts = getattr(ctx, "_api_candidates", None)
                if drafts is None:
                    drafts = []
                    setattr(ctx, "_api_candidates", drafts)
                drafts.append(FindingDraft(
                    "api-spec-discovery", "Potential broken object-level authorization candidate", "medium",
                    f"OpenAPI operation {operation.get('method')} {op_path} contains an object identifier but declares no effective authentication requirement.",
                    "Require authorization on every object access and verify the requested object belongs to the authenticated principal. Confirm with approved test identities before treating this as exploitable.",
                    response, "CWE-639", "API1:2023 Broken Object Level Authorization", "low",
                    excerpt_override="OpenAPI metadata only; no object access was attempted."))
    if found == 0 and not any(row.get("check_id") == "api-spec-discovery" for row in ctx.coverage):
        ctx.coverage.append({"check_id": "api-spec-discovery", "probe": "*", "status": "tested",
                             "reason": "No API schema found at configured paths"})
    return getattr(ctx, "_api_candidates", [])


def run_tls_configuration(ctx: CheckContext) -> list[FindingDraft]:
    if urlsplit(ctx.target_url).scheme.lower() != "https":
        ctx.coverage.append({"check_id": "tls-configuration", "probe": ctx.origin,
                             "status": "not_applicable", "reason": "Target URL uses HTTP; no TLS handshake was attempted."})
        return []
    tls_url = ctx.origin + "/"
    result = ctx.executor.probe_tls(tls_url)
    observation = {"state": result.state, "hostname": result.host, "port": result.port,
                   "resolved_ip": result.resolved_ip, "tls_version": result.tls_version,
                   "cipher": result.cipher, "certificate_expires": result.certificate_expires,
                   "error": result.error}
    payload = json.dumps(observation, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    evidence = FetchResult(tls_url, tls_url, "TLS_HANDSHAKE", 0, {}, [], payload,
                           False, iso(), [], digest, digest)
    ctx.coverage.append({"check_id": "tls-configuration", "probe": ctx.origin,
                         "status": "failed" if result.state == "handshake_failed" else "tested",
                         "reason": result.state, "tls_version": result.tls_version,
                         "cipher": result.cipher, "certificate_expires": result.certificate_expires})
    if result.state == "certificate_invalid":
        return [FindingDraft("tls-configuration", "TLS certificate validation failed", "high",
            f"A standard certificate-validating TLS handshake to {result.host}:{result.port} failed: {result.error or 'certificate rejected'}.",
            "Install a currently valid certificate whose subject matches the hostname and whose chain is trusted by standard clients.",
            evidence, "CWE-295", "A02:2021 Cryptographic Failures", "high",
            excerpt_override=json.dumps(observation, sort_keys=True))]
    return []


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        key = "href" if tag in ("a", "area", "link") else "src" if tag in ("script", "iframe") else None
        if key and values.get(key):
            self.links.append(values[key])


def _safe_crawl_links(html: str, base_url: str) -> list[str]:
    parser = _LinkParser()
    parser.feed(html)
    base = urlsplit(base_url)
    origin = (base.scheme.lower(), (base.hostname or "").lower(), base.port or (443 if base.scheme == "https" else 80))
    found: set[str] = set()
    for link in parser.links[:2000]:
        candidate = urldefrag(urljoin(base_url, link.strip()))[0]
        parsed = urlsplit(candidate)
        candidate_origin = (parsed.scheme.lower(), (parsed.hostname or "").lower(),
                            parsed.port or (443 if parsed.scheme == "https" else 80))
        if candidate_origin != origin or parsed.username or parsed.password:
            continue
        if re.search(r"/(?:logout|signout|unsubscribe|delete|remove|reset)(?:/|$)", parsed.path, re.I):
            continue
        found.add(candidate)
    return sorted(found)


def run_web_crawl(ctx: CheckContext) -> list[FindingDraft]:
    """Bounded same-origin GET crawl. It never submits forms or mutates state."""
    limit = config.CRAWL_MAX_PAGES
    queue = [(ctx.target_url, 0)]
    seen: set[str] = set()
    while queue and len(seen) < limit:
        url, depth = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            result = ctx.executor.fetch(url, method="GET", follow_redirects=False)
            ctx.coverage.append({"check_id": "web-crawl", "probe": url, "status": "tested",
                                 "reason": f"HTTP {result.status}"})
        except ScopeViolation as exc:
            ctx.coverage.append({"check_id": "web-crawl", "probe": url, "status": "blocked",
                                 "reason": exc.decision.code})
            continue
        if depth == 0 and "html" in result.headers.get("content-type", "").lower():
            for link in _safe_crawl_links(result.text(config.MAX_BODY_BYTES), result.final_url):
                if link not in seen and all(link != queued for queued, _ in queue):
                    queue.append((link, 1))
                    if len(queue) + len(seen) >= limit:
                        break
    if queue:
        ctx.coverage.append({"check_id": "web-crawl", "probe": "*", "status": "skipped",
                             "reason": f"page limit reached ({limit})"})
    return []


def run_http_method_posture(ctx: CheckContext) -> list[FindingDraft]:
    """Use only OPTIONS to inspect declared methods; never send state-changing methods."""
    response = ctx.executor.fetch(ctx.target_url, method="OPTIONS", follow_redirects=False)
    allowed = response.headers.get("allow", "not declared")[:300]
    ctx.coverage.append({"check_id": "http-method-posture", "probe": "OPTIONS",
                         "status": "tested", "reason": f"HTTP {response.status}; Allow: {allowed}"})
    return []


CORS_PROBE_ORIGINS = config.CORS_PROBE_ORIGINS

def run_cors_policy(ctx: CheckContext) -> list[FindingDraft]:
    """Test whether the target reflects a benign untrusted Origin on a GET response, across multiple origins."""
    findings = []
    target = urlsplit(ctx.target_url)
    target_origin = f"{target.scheme}://{target.netloc}"
    hostname = target.hostname or "target"
    target_lookalike = f"{target.scheme}://{hostname}.attacker.invalid"
    probe_origins = list(dict.fromkeys([*config.CORS_PROBE_ORIGINS, target_lookalike, target_origin]))
    for probe_origin in probe_origins:
        response = ctx.executor.fetch(ctx.target_url, method="GET", headers={"Origin": probe_origin},
                                      follow_redirects=False)
        allowed_origin = response.headers.get("access-control-allow-origin", "").strip()
        credentials = response.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        ctx.coverage.append({"check_id": "cors-policy", "probe": f"GET with Origin {probe_origin}",
                             "status": "tested", "reason": "Origin reflected" if allowed_origin == probe_origin else
                             "Origin was not reflected"})
        if allowed_origin == probe_origin and credentials and probe_origin != target_origin:
            findings.append(FindingDraft("cors-policy", "CORS reflects an untrusted Origin with credentials enabled", "medium",
                f"The response reflected {probe_origin} and allowed credentials. This indicates a permissive CORS policy; "
                "the probe did not send user credentials, so authenticated data access was not tested.",
                "Use an explicit allowlist of trusted origins, and enable credentialed CORS only for those origins.",
                response, "CWE-942", "A05:2021 Security Misconfiguration", "medium",
                excerpt_override="", rule_key="cors-origin-reflection"))
    if findings:
        return findings
    return []


def api_operation_inventory(document: dict) -> list[dict]:
    """Extract bounded operation metadata only; never resolves refs or sends operation requests."""
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return []
    global_security = document.get("security")
    output = []
    methods = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
    sensitive_name = re.compile(r"password|secret|token|credential|api.?key|ssn|payment|card", re.I)
    for path, path_item in sorted(paths.items(), key=lambda item: str(item[0])):
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 512 or not isinstance(path_item, dict):
            continue
        for method, operation in sorted(path_item.items()):
            if method.lower() not in methods or not isinstance(operation, dict):
                continue
            operation_security = operation.get("security", global_security)
            if operation_security == []:
                auth = "public_declared"
            elif isinstance(operation_security, list) and operation_security:
                auth = "protected_declared"
            else:
                auth = "not_declared"
            fields = []
            body = operation.get("requestBody")
            if isinstance(body, dict):
                content = body.get("content")
                if isinstance(content, dict):
                    for media in content.values():
                        schema = media.get("schema") if isinstance(media, dict) else None
                        props = schema.get("properties") if isinstance(schema, dict) else None
                        if isinstance(props, dict):
                            fields.extend(str(name)[:100] for name in props if sensitive_name.search(str(name)))
            output.append({"method": method.upper(), "path": path, "auth_declaration": auth,
                           "sensitive_field_names": sorted(set(fields))[:20],
                           "runtime_authorization_verified": False})
            if len(output) >= config.MAX_API_OPERATIONS:
                return output
    return output


CHECKS: dict[str, Check] = {
    "security-headers": Check("security-headers", "HTTP security header review", "passive", 1, run_security_headers),
    "exposed-files": Check("exposed-files", "Sensitive file and backup exposure", "safe-active", 11, run_exposed_files),
    "network-surface": Check("network-surface", "Authorized TCP port and service discovery", "safe-active", 0, run_network_surface),
    "api-spec-discovery": Check("api-spec-discovery", "OpenAPI / Swagger schema discovery", "safe-active", len(config.API_SPEC_PATHS), run_api_spec_discovery),
    "tls-configuration": Check("tls-configuration", "TLS certificate and protocol review", "safe-active", 1, run_tls_configuration),
    "web-crawl": Check("web-crawl", "Same-origin endpoint crawl", "safe-active", config.CRAWL_MAX_PAGES, run_web_crawl),
    "http-method-posture": Check("http-method-posture", "HTTP method posture (OPTIONS only)", "safe-active", 1, run_http_method_posture),
    "cors-policy": Check("cors-policy", "CORS origin policy review", "safe-active",
                          len(config.CORS_PROBE_ORIGINS) + 2, run_cors_policy),
    "safe-validation": Check("safe-validation", "Guarded lab validation probes", "safe-active", 5, run_lab_validation),
}
