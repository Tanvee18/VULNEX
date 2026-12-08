"""Redacted assessment traffic history and derived site map."""
import json
import re
import shlex
from difflib import unified_diff
from urllib.parse import parse_qsl, urljoin, urlsplit

from . import db
from .findings import _redact_headers, _redact_url

_SENSITIVE = re.compile(
    r'(?i)("?(?:password|passwd|secret|token|api[_-]?key|authorization|access[_-]?key)"?\s*[:=]\s*)'
    r'("[^"\r\n]*"|\'[^\'\r\n]*\'|[^,;\s&}]+)'
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/-]+=*")


def _safe_excerpt(result) -> str:
    path = urlsplit(result.final_url).path.lower()
    if (path.startswith("/.git/") or path in ("/.env", "/.ds_store", "/backup.zip", "/backup.tar.gz",
            "/backup.sql", "/config.php~", "/wp-config.php.bak", "/appsettings.json")):
        return ""
    content_type = result.headers.get("content-type", "").lower()
    if not any(kind in content_type for kind in ("text/", "json", "xml", "javascript", "html")):
        return ""
    text = result.text(4096)
    text = _SENSITIVE.sub(r"\1<redacted>", text)
    return _BEARER.sub(r"\1<redacted>", text)


def record(job_id: int, result) -> None:
    safe_url = _redact_url(result.final_url)
    headers = _redact_headers(result.raw_headers)
    content_type = next((str(v)[:200] for k, v in headers if str(k).lower() == "content-type"), None)
    request = {"method": result.method, "url": _redact_url(result.url),
               "final_url": safe_url, "redirects": [_redact_url(u) for u in result.redirects]}
    response = {"status": result.status, "headers": headers, "truncated": result.truncated,
                "body_sha256": result.body_sha256}
    with db.tx() as conn:
        cursor = conn.execute(
            "INSERT INTO traffic_records(job_id,method,url,status,content_type,request_json,response_json,body_excerpt,captured_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (job_id, result.method, safe_url, result.status, content_type,
             json.dumps(request, sort_keys=True), json.dumps(response, sort_keys=True),
             _safe_excerpt(result), result.captured_at),
        )
        return cursor.lastrowid


def get_record(job_id: int, record_id: int) -> dict | None:
    with db.read() as conn:
        row = conn.execute(
            "SELECT id,job_id,method,url,status,content_type,request_json,response_json,body_excerpt,captured_at "
            "FROM traffic_records WHERE job_id=? AND id=?", (job_id, record_id),
        ).fetchone()
    return dict(row) if row else None


def curl_command(row: dict) -> str:
    request = json.loads(row["request_json"])
    return "curl -i -X " + shlex.quote(row["method"]) + " " + shlex.quote(request["url"])


def response_diff(job_id: int, first_id: int, second_id: int) -> dict:
    first, second = get_record(job_id, first_id), get_record(job_id, second_id)
    if not first or not second:
        raise ValueError("both traffic records must belong to this assessment")
    diff = "".join(unified_diff(first["body_excerpt"].splitlines(keepends=True),
                               second["body_excerpt"].splitlines(keepends=True),
                               fromfile=f"response-{first_id}", tofile=f"response-{second_id}"))
    return {"first_id": first_id, "second_id": second_id, "diff": diff[:20000]}


def har_export(job_id: int, max_entries: int = 5000) -> dict:
    """Create a bounded HAR 1.2 file from redacted traffic records."""
    records = []
    total = 0
    while len(records) < max_entries:
        page = list_records(job_id, limit=min(200, max_entries - len(records)), offset=len(records))
        total = page["total"]
        if not page["items"]:
            break
        records.extend(page["items"])
    entries = []
    for row in reversed(records):
        request = json.loads(row["request_json"])
        response = json.loads(row["response_json"])
        parsed = urlsplit(request["url"])
        query = [{"name": name, "value": value} for name, value in parse_qsl(parsed.query, keep_blank_values=True)]
        entries.append({
            "startedDateTime": row["captured_at"], "time": 0,
            "request": {"method": row["method"], "url": request["url"], "httpVersion": "HTTP/1.1",
                        "headers": [], "queryString": query, "cookies": [], "headersSize": -1, "bodySize": 0},
            "response": {"status": row["status"], "statusText": "", "httpVersion": "HTTP/1.1",
                         "headers": [{"name": str(k), "value": str(v)} for k, v in response.get("headers", [])],
                         "cookies": [], "content": {"size": len(row["body_excerpt"].encode()),
                         "mimeType": row["content_type"] or "application/octet-stream", "text": row["body_excerpt"]},
                         "redirectURL": "", "headersSize": -1, "bodySize": -1},
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0}, "_vulnexRecordId": row["id"],
        })
    return {"log": {"version": "1.2", "creator": {"name": "VULNEX", "version": "0.2"}, "entries": entries},
            "truncated": total > len(records), "records_included": len(entries)}


def list_records(job_id: int, *, method: str | None = None, status: int | None = None,
                 query: str | None = None, limit: int = 100, offset: int = 0) -> dict:
    clauses, args = ["job_id=?"], [job_id]
    if method:
        clauses.append("method=?")
        args.append(method.upper())
    if status is not None:
        clauses.append("status=?")
        args.append(status)
    if query:
        clauses.append("(url LIKE ? OR content_type LIKE ? OR body_excerpt LIKE ?)")
        needle = f"%{query[:160]}%"
        args.extend((needle, needle, needle))
    where = " AND ".join(clauses)
    with db.read() as conn:
        count = conn.execute(f"SELECT COUNT(*) n FROM traffic_records WHERE {where}", args).fetchone()["n"]
        rows = conn.execute(
            f"SELECT id,job_id,method,url,status,content_type,request_json,response_json,body_excerpt,captured_at "
            f"FROM traffic_records WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*args, min(max(limit, 1), 200), max(offset, 0)],
        ).fetchall()
    return {"total": count, "items": [dict(row) for row in rows], "limit": min(max(limit, 1), 200),
            "offset": max(offset, 0)}


def site_map(job_id: int) -> list[dict]:
    with db.read() as conn:
        rows = conn.execute(
            "SELECT url,method,status,content_type,captured_at FROM traffic_records WHERE job_id=? ORDER BY id",
            (job_id,),
        ).fetchall()
        job = conn.execute("SELECT target_url,coverage_json FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
    endpoints: dict[str, dict] = {}
    for row in rows:
        parts = urlsplit(row["url"])
        key = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        entry = endpoints.setdefault(key, {"url": key, "host": parts.netloc, "path": parts.path or "/",
            "methods": set(), "statuses": set(), "content_types": set(), "parameters": set(),
            "sources": {"observed"}, "requests": 0})
        entry["methods"].add(row["method"])
        entry["statuses"].add(row["status"])
        if row["content_type"]:
            entry["content_types"].add(row["content_type"].split(";", 1)[0])
        entry["parameters"].update(key for key, _ in parse_qsl(parts.query, keep_blank_values=True))
        entry["requests"] += 1
    if job:
        target = urlsplit(job["target_url"])
        target_origin = (target.scheme.lower(), (target.hostname or "").lower(),
                         target.port or (443 if target.scheme == "https" else 80))
        for item in json.loads(job["coverage_json"] or "[]"):
            if item.get("check_id") != "api-spec-discovery" or item.get("status") != "found":
                continue
            for operation in item.get("operations", []):
                path = operation.get("path")
                method = operation.get("method", "GET").upper()
                if not isinstance(path, str) or not path.startswith("/") or method not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                candidate = urlsplit(urljoin(job["target_url"], path))
                try:
                    origin = (candidate.scheme.lower(), (candidate.hostname or "").lower(),
                              candidate.port or (443 if candidate.scheme == "https" else 80))
                except ValueError:
                    continue
                if origin != target_origin:
                    continue
                key = f"{candidate.scheme}://{candidate.netloc}{candidate.path or '/'}"
                entry = endpoints.setdefault(key, {"url": key, "host": candidate.netloc,
                    "path": candidate.path or "/", "methods": set(), "statuses": set(),
                    "content_types": set(), "parameters": set(), "sources": set(), "requests": 0})
                entry["methods"].add(method)
                entry["parameters"].update(re.findall(r"\{([^{}]+)\}", path))
                entry["parameters"].update(operation.get("sensitive_field_names", []))
                entry["sources"].add("OpenAPI")
    return [{**item, "methods": sorted(item["methods"]), "statuses": sorted(item["statuses"]),
             "content_types": sorted(item["content_types"]), "parameters": sorted(item["parameters"]),
             "sources": sorted(item["sources"])}
            for item in sorted(endpoints.values(), key=lambda endpoint: endpoint["path"])]


def technologies(job_id: int) -> list[dict]:
    """Return low-confidence passive technology hints from captured responses only."""
    patterns = [
        ("WordPress", re.compile(r"wp-content|wp-includes", re.I)),
        ("Drupal", re.compile(r"Drupal\.settings|/sites/default/", re.I)),
        ("Next.js", re.compile(r"__NEXT_DATA__|/_next/", re.I)),
        ("React", re.compile(r"react(?:[-.][0-9.]+)?(?:\.production)?\.min\.js|data-reactroot|reactroot", re.I)),
        ("Vue.js", re.compile(r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js|data-v-[a-f0-9]+", re.I)),
        ("Angular", re.compile(r"ng-version=|angular(?:\.min)?\.js", re.I)),
        ("jQuery", re.compile(r"jquery(?:[-.][0-9.]+)?(?:\.min)?\.js", re.I)),
        ("Bootstrap", re.compile(r"bootstrap(?:[-.][0-9.]+)?(?:\.min)?\.(?:css|js)", re.I)),
        ("ASP.NET", re.compile(r"__VIEWSTATE|\.aspx(?:\?|\"|')", re.I)),
        ("Django", re.compile(r"csrfmiddlewaretoken|csrftoken", re.I)),
        ("OpenAPI / Swagger", re.compile(r"\"(?:openapi|swagger)\"\s*:", re.I)),
    ]
    with db.read() as conn:
        rows = conn.execute(
            "SELECT url,content_type,response_json,body_excerpt FROM traffic_records WHERE job_id=? ORDER BY id", (job_id,)
        ).fetchall()
    signals: dict[str, set[tuple[str, str]]] = {}
    for row in rows:
        host = urlsplit(row["url"]).netloc
        response = json.loads(row["response_json"])
        for name, value in response.get("headers", []):
            lower = str(name).lower()
            if lower in ("server", "x-powered-by", "x-aspnet-version", "x-generator") and value:
                signals.setdefault(host, set()).add((str(value)[:160], f"{lower} header"))
            if lower == "set-cookie":
                cookie = str(value).split("=", 1)[0].lower()
                cookie_tech = {"phpsessid": "PHP", "jsessionid": "Java Servlet", "laravel_session": "Laravel",
                               "connect.sid": "Express", "csrftoken": "Django", "asp.net_sessionid": "ASP.NET"}.get(cookie)
                if cookie_tech:
                    signals.setdefault(host, set()).add((cookie_tech, "cookie name"))
            if lower == "server":
                server = str(value).lower()
                for marker, technology in (("uvicorn", "Uvicorn"), ("gunicorn", "Gunicorn"),
                                           ("nginx", "Nginx"), ("apache", "Apache"), ("caddy", "Caddy")):
                    if marker in server:
                        signals.setdefault(host, set()).add((technology, "Server header signature"))
        body = row["body_excerpt"]
        observed = row["url"] + " " + body
        for name, pattern in patterns:
            if pattern.search(observed):
                source = "asset URL or response body signature"
                signals.setdefault(host, set()).add((name, source))
    return [{"host": host, "hints": [{"name": name, "source": source, "confidence": "low"}
                                        for name, source in sorted(hints)]}
            for host, hints in sorted(signals.items())]


def drift(job_id: int, authorization_id: int) -> dict:
    """Compare observations with the immediately preceding completed assessment."""
    with db.read() as conn:
        previous = conn.execute(
            "SELECT id FROM scan_jobs WHERE authorization_id=? AND id<? AND state='done' ORDER BY id DESC LIMIT 1",
            (authorization_id, job_id),
        ).fetchone()
        current = conn.execute("SELECT state FROM scan_jobs WHERE id=? AND authorization_id=?",
                               (job_id, authorization_id)).fetchone()
        if not current or current["state"] != "done":
            raise ValueError("drift is available after the assessment completes")
        if not previous:
            return {"previous_job_id": None, "message": "No earlier completed assessment exists for this authorization."}
        previous_id = previous["id"]
        findings_by_job = {}
        for identifier in (previous_id, job_id):
            findings_by_job[identifier] = {
                f"{row['check_id']}|{row['asset']}|{row['title']}": row["severity"]
                for row in conn.execute("SELECT check_id,asset,title,severity FROM findings WHERE job_id=?", (identifier,))
            }
        endpoints_by_job = {}
        for identifier in (previous_id, job_id):
            endpoints_by_job[identifier] = {
                f"{row['method']}|{urlsplit(row['url']).netloc}|{urlsplit(row['url']).path or '/'}"
                for row in conn.execute("SELECT method,url FROM traffic_records WHERE job_id=?", (identifier,))
            }
    old_findings, new_findings = findings_by_job[previous_id], findings_by_job[job_id]
    old_endpoints, new_endpoints = endpoints_by_job[previous_id], endpoints_by_job[job_id]
    return {
        "previous_job_id": previous_id,
        "findings": {"new": [{"key": key, "severity": new_findings[key]} for key in sorted(new_findings.keys() - old_findings.keys())],
                     "not_observed_now": [{"key": key, "severity": old_findings[key]} for key in sorted(old_findings.keys() - new_findings.keys())],
                     "unchanged": len(old_findings.keys() & new_findings.keys())},
        "endpoints": {"new": sorted(new_endpoints - old_endpoints),
                      "not_observed_now": sorted(old_endpoints - new_endpoints),
                      "unchanged": len(old_endpoints & new_endpoints)},
        "caveat": "Not observed now does not prove remediation; scan coverage and application state may differ.",
    }


def passive_findings(job_id: int):
    """Analyze every captured response for common header/cookie posture issues."""
    import hashlib
    from .checks import _cookie_findings
    from .findings import FindingDraft
    from .scoped_executor import FetchResult

    drafts = []
    emitted: set[tuple[str, str]] = set()

    def add_once(draft):
        host = urlsplit(draft.evidence.final_url).netloc.lower()
        key = (host, draft.title)
        if key not in emitted:
            emitted.add(key)
            drafts.append(draft)

    with db.read() as conn:
        rows = conn.execute("SELECT * FROM traffic_records WHERE job_id=? ORDER BY id", (job_id,)).fetchall()
    for row in rows:
        response = json.loads(row["response_json"])
        raw_headers = response.get("headers", [])
        headers = {str(key).lower(): str(value) for key, value in raw_headers}
        body = row["body_excerpt"].encode("utf-8")
        digest = response.get("body_sha256") or hashlib.sha256(body).hexdigest()
        evidence = FetchResult(row["url"], row["url"], row["method"], row["status"], headers,
                               raw_headers, body, bool(response.get("truncated")), row["captured_at"],
                               [], digest, digest)
        for draft in _cookie_findings(evidence):
            add_once(draft)
        owasp = "A05:2021 Security Misconfiguration"
        rules = [
            ("content-security-policy", "Missing Content-Security-Policy", "medium", "CWE-693",
             "Add a restrictive Content-Security-Policy header; begin with report-only mode."),
            ("x-content-type-options", "Missing X-Content-Type-Options", "low", "CWE-693",
             "Send X-Content-Type-Options: nosniff on application responses."),
            ("referrer-policy", "Missing Referrer-Policy", "low", "CWE-200",
             "Set a deliberate Referrer-Policy such as strict-origin-when-cross-origin."),
        ]
        for header, title, severity, cwe, fix in rules:
            if header not in headers:
                add_once(FindingDraft("security-headers", title, severity,
                    f"Captured response {row['url']} did not include the {header} header.",
                    fix, evidence, cwe, owasp, "medium", excerpt_override=""))
        csp = headers.get("content-security-policy", "")
        if "x-frame-options" not in headers and "frame-ancestors" not in csp:
            add_once(FindingDraft("security-headers", "Missing clickjacking protection", "medium",
                f"Captured response {row['url']} has neither X-Frame-Options nor CSP frame-ancestors.",
                "Set Content-Security-Policy frame-ancestors or X-Frame-Options.",
                evidence, "CWE-1021", owasp, "medium", excerpt_override=""))
        if row["url"].lower().startswith("https://") and "strict-transport-security" not in headers:
            add_once(FindingDraft("security-headers", "Missing Strict-Transport-Security", "medium",
                f"Captured HTTPS response {row['url']} did not include HSTS.",
                "Set a suitable Strict-Transport-Security policy after HTTPS is stable.",
                evidence, "CWE-319", owasp, "medium", excerpt_override=""))
        server = headers.get("server", "")
        if re.search(r"\d+\.\d+", server):
            add_once(FindingDraft("security-headers", "Server version disclosure",
                "info", f"Captured response discloses the server banner {server[:120]}.",
                "Suppress or generalize detailed server version headers.", evidence,
                "CWE-200", "A05:2021 Security Misconfiguration", "medium", excerpt_override=""))
    return drafts
