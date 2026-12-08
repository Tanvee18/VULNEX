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
    return {"source": "real_records", "authorizations": {"total": auths["n"], "verified": auths["v"] or 0},
            "jobs_by_state": jobs, "findings_by_severity": {s: sev.get(s, 0) for s in SEVERITY_ORDER},
            "total_findings": sum(sev.values()), "assets_with_findings": assets}
