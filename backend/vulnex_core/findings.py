"""Findings + proof-carrying evidence storage."""
import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import db
from .scoped_executor import FetchResult
from .util import iso

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_SECRET_NAME = re.compile(r"(?:pass(?:word)?|secret|token|auth|session|api[_-]?key|credential|cookie)", re.I)

# Contextual triage is deliberately separate from CVSS. These defaults are
# conservative when an authorization does not provide business metadata.
_SEVERITY_CONTEXT = {"critical": 1.0, "high": 0.8, "medium": 0.55, "low": 0.3, "info": 0.1}
_CONFIDENCE_CONTEXT = {"high": 1.0, "medium": 0.7, "low": 0.4}


def _redact_url(url: str) -> str:
    parts = urlsplit(url)
    query = [(key, "<redacted>" if _SECRET_NAME.search(key) else value)
             for key, value in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _redact_headers(headers: list) -> list:
    safe = []
    for key, value in headers:
        name = str(key).lower()
        if name in {"authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate"}:
            safe.append((key, "<redacted>"))
        elif name == "set-cookie":
            pieces = str(value).split(";")
            cookie_name = pieces[0].split("=", 1)[0].strip()
            safe.append((key, "=".join((cookie_name, "<redacted>")) + (";" + ";".join(pieces[1:]) if len(pieces) > 1 else "")))
        else:
            safe.append((key, value))
    return safe


@dataclass
class FindingDraft:
    check_id: str
    title: str
    severity: str
    description: str
    remediation: str
    evidence: FetchResult
    cwe: str | None = None
    owasp: str | None = None
    confidence: str = "high"
    excerpt_override: str | None = None   # use when the body may contain secrets
    rule_key: str | None = None            # stable cross-tool rule identifier


def _fingerprint(draft: FindingDraft, asset: str) -> str:
    parsed = urlsplit(asset)
    rule = draft.rule_key or f"{draft.cwe or ''}:{re.sub(r'[^a-z0-9]+', ' ', draft.title.lower()).strip()}"
    query_names = sorted(key.lower() for key, _ in parse_qsl(parsed.query, keep_blank_values=True))
    identity = {"host": (parsed.hostname or "").lower(), "port": parsed.port,
                "path": parsed.path or "/", "query_names": query_names, "rule": rule.lower()}
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def store(conn, job_id: int, draft: FindingDraft) -> int | None:
    ev = draft.evidence
    ev_id = uuid.uuid4().hex
    excerpt = draft.excerpt_override if draft.excerpt_override is not None else ev.text(2048)
    description = draft.description.replace(ev.final_url, _redact_url(ev.final_url)).replace(
        ev.url, _redact_url(ev.url))
    conn.execute(
        "INSERT INTO evidence(id,job_id,tool,request_json,response_json,body_excerpt,body_sha256,"
        "evidence_hash,captured_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (ev_id, job_id, draft.check_id,
         json.dumps({"method": ev.method, "url": _redact_url(ev.url), "final_url": _redact_url(ev.final_url),
                     "redirects": [_redact_url(url) for url in ev.redirects]}),
         json.dumps({"status": ev.status, "headers": _redact_headers(ev.raw_headers), "truncated": ev.truncated}),
         excerpt, ev.body_sha256, ev.evidence_hash, ev.captured_at),
    )
    safe_asset = _redact_url(ev.final_url)
    fingerprint = _fingerprint(draft, safe_asset)
    prior = conn.execute("SELECT finding_id FROM finding_fingerprints WHERE job_id=? AND fingerprint=?",
                         (job_id, fingerprint)).fetchone()
    if prior:
        finding_id = prior["finding_id"]
    else:
        cur = conn.execute(
            "INSERT OR IGNORE INTO findings(job_id,check_id,asset,title,severity,cwe,owasp,description,"
            "remediation,confidence,evidence_id,first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (job_id, draft.check_id, safe_asset, draft.title, draft.severity, draft.cwe, draft.owasp,
             description, draft.remediation, draft.confidence, ev_id, iso()),
        )
        if cur.rowcount:
            finding_id = cur.lastrowid
        else:
            existing = conn.execute(
                "SELECT id FROM findings WHERE job_id=? AND check_id=? AND asset=? AND title=?",
                (job_id, draft.check_id, safe_asset, draft.title),
            ).fetchone()
            finding_id = existing["id"] if existing else None
        if finding_id is not None:
            conn.execute("INSERT OR IGNORE INTO finding_fingerprints(job_id,fingerprint,finding_id) VALUES (?,?,?)",
                         (job_id, fingerprint, finding_id))
    if finding_id is not None:
        conn.execute("INSERT OR IGNORE INTO finding_evidence(finding_id,evidence_id,attached_at) VALUES (?,?,?)",
                     (finding_id, ev_id, iso()))
    return finding_id


def priority_details(row, *, lab_mode: bool) -> dict:
    """Explainable prototype priority (separate from CVSS); unknown asset importance is explicit."""
    severity = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1}.get(row["severity"], 1)
    confidence = {"high": 8, "medium": 5, "low": 2}.get(row["confidence"], 4)
    exposure = 2 if lab_mode else 3
    importance = 3
    weights = {"severity": 0.65, "exposure": 0.15, "asset_importance": 0.05, "confidence": 0.15}
    components = {"severity": severity, "exposure": exposure,
                  "asset_importance": importance, "confidence": confidence}
    contributions = {key: round(value * components[key] * 10, 1) for key, value in weights.items()}
    score = round(sum(contributions.values()), 1)
    return {"score": score, "scale": "0-100; custom priority, not CVSS",
            "components": components, "weights": weights, "weighted_contributions": contributions,
            "defaults": {"asset_importance": "unknown; conservative provisional value 3",
                         "exposure": "2 for administrator-attested lab; otherwise provisional value 3"}}


def contextual_risk_details(row, *, lab_mode: bool, asset_importance: float | None = None,
                            threat_context: float | None = None) -> dict:
    """Return an explainable business-context triage score, never a CVSS score.

    ``asset_importance`` and ``threat_context`` are normalized 0..1 values for
    future authorization/intelligence inputs. Until those inputs are supplied,
    the model uses conservative documented defaults rather than inventing
    business criticality. This makes prioritization useful while remaining
    honest about what was and was not provided by the operator.
    """
    severity = _SEVERITY_CONTEXT.get(str(row["severity"]).lower(), 0.1)
    confidence = _CONFIDENCE_CONTEXT.get(str(row["confidence"]).lower(), 0.5)
    exposure = 0.25 if lab_mode else 0.75
    importance = 0.5 if asset_importance is None else max(0.0, min(1.0, float(asset_importance)))
    threat = 0.5 if threat_context is None else max(0.0, min(1.0, float(threat_context)))
    weights = {"severity": 0.45, "confidence": 0.20, "exposure": 0.15,
               "asset_importance": 0.10, "threat_context": 0.10}
    components = {"severity": severity, "confidence": confidence, "exposure": exposure,
                  "asset_importance": importance, "threat_context": threat}
    contributions = {key: round(value * components[key] * 100, 1) for key, value in weights.items()}
    score = round(sum(contributions.values()), 1)
    return {
        "score": score,
        "scale": "0-100; contextual triage, not CVSS v3.1 or v4.0",
        "components": components,
        "weights": weights,
        "weighted_contributions": contributions,
        "defaults": {
            "asset_importance": "0.5 because no business criticality was supplied",
            "threat_context": "0.5 because no threat-intelligence context was supplied",
            "exposure": "0.25 for an administrator-attested private lab; 0.75 otherwise",
        },
    }


def curl_replay(evidence_row) -> str:
    req = json.loads(evidence_row["request_json"])
    if req.get("method") == "STATIC":
        return "Static source evidence only; no HTTP request can be replayed."
    return f"curl -i -X {req['method']} '{req['final_url']}'   # replay ONLY against an authorized target"


def stats() -> dict:
    with db.read() as c:
        sev = {r["severity"]: r["n"] for r in c.execute(
            "SELECT severity, COUNT(*) n FROM findings GROUP BY severity")}
        jobs = {r["state"]: r["n"] for r in c.execute(
            "SELECT state, COUNT(*) n FROM scan_jobs GROUP BY state")}
        auths = c.execute("SELECT COUNT(*) n, SUM(status='verified') v FROM authorizations").fetchone()
        assets = c.execute("SELECT COUNT(DISTINCT asset) n FROM findings").fetchone()["n"]
        priority_rows = c.execute(
            "SELECT f.severity, f.confidence, COALESCE(a.lab_mode, 0) lab_mode "
            "FROM findings f JOIN scan_jobs j ON j.id=f.job_id "
            "LEFT JOIN authorizations a ON a.id=j.authorization_id WHERE f.status='open'"
        ).fetchall()
    priorities = [priority_details(row, lab_mode=bool(row["lab_mode"]))["score"] for row in priority_rows]
    return {"source": "real_records", "authorizations": {"total": auths["n"], "verified": auths["v"] or 0},
            "jobs_by_state": jobs, "findings_by_severity": {s: sev.get(s, 0) for s in SEVERITY_ORDER},
            "total_findings": sum(sev.values()), "assets_with_findings": assets,
            "top_priority": max(priorities) if priorities else None}


def _redact_json_body(body: str) -> str:
    """Redact known JSON-sensitive keys and high-entropy tokens from a JSON string."""
    if not body:
        return body
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return body

    # Define sensitive keys — always redact their values regardless of length
    sensitive_keys = {
        "password", "token", "secret", "api_key", "authorization",
        "credential", "auth_token", "access_token", "refresh_token"
    }

    def redact_dict(d):
        """Redact values for sensitive keys in a dict."""
        result = {}
        for k, v in d.items():
            if k in sensitive_keys:
                # Always redact the value for a sensitive key
                if isinstance(v, str):
                    v = "<redacted>"
                elif isinstance(v, dict):
                    v = redact_dict(v)
                elif isinstance(v, list):
                    v = [redact_item(item) for item in v]
            elif isinstance(v, dict):
                v = redact_dict(v)
            elif isinstance(v, list):
                v = [redact_item(item) for item in v]
            result[k] = v
        return result

    def redact_item(item):
        """Redact sensitive values in a single item (dict, list, or str)."""
        if isinstance(item, dict):
            return redact_dict(item)
        elif isinstance(item, list):
            return [redact_item(i) for i in item]
        elif isinstance(item, str):
            # Redact high-entropy tokens (>= 32 chars of alphanumeric/+/)
            if len(item) >= 32 and re.match(r'^[A-Za-z0-9+/=]+$', item):
                return "<redacted>"
            return item
        return item

    def redact_value(value, path=""):
        """Recursively redact values for sensitive keys."""
        if isinstance(value, dict):
            return redact_dict(value)
        elif isinstance(value, list):
            return [redact_item(i) for i in value]
        elif isinstance(value, str):
            # Redact high-entropy tokens (>= 32 chars of alphanumeric/+/)
            if len(value) >= 32 and re.match(r'^[A-Za-z0-9+/=]+$', value):
                return "<redacted>"
            return value
        return value

    data = redact_value(data)
    return json.dumps(data, ensure_ascii=False)


def _redact_json(body: str) -> str:
    """Redact known JSON-sensitive keys and high-entropy tokens from a JSON string.
    Alias for _redact_json_body; kept for test compatibility."""
    return _redact_json_body(body)


def _redact_body(body: str) -> str:
    """Redact high-entropy tokens and sensitive values from plain text body."""
    if not body:
        return body

    # Redact high-entropy tokens (>= 32 chars of alphanumeric/base64/URL-safe)
    high_entropy_pattern = r'[A-Za-z0-9+/\-_]{32,}'
    body = re.sub(high_entropy_pattern, "<redacted>", body)

    # Redact known sensitive patterns
    sensitive_patterns = [
        r'"password"\s*:\s*"[^"]*"',
        r'"token"\s*:\s*"[^"]*"',
        r'"secret"\s*:\s*"[^"]*"',
        r'"api_key"\s*:\s*"[^"]*"',
    ]
    for pat in sensitive_patterns:
        body = re.sub(pat, '"<redacted>"', body)

    return body
