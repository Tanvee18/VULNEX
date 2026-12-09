"""Certificate Transparency discovery for authorized public domains.

This is passive metadata collection only. Returned names are candidates and are
never scanned automatically; they must already be in the authorization scope.
"""
import json
import ssl
from datetime import datetime, timezone
from urllib.parse import quote
from urllib.request import Request, urlopen

from . import config
from .netguard import normalize_host
from . import db


def discover(domain: str, *, opener=urlopen) -> list[str]:
    root = normalize_host(domain)
    endpoint = getattr(config, "CT_LOG_ENDPOINT", "https://crt.sh/?q=%25.{domain}&output=json").format(domain=quote(root))
    request = Request(endpoint, headers={"Accept": "application/json", "User-Agent": config.USER_AGENT})
    context = ssl.create_default_context()
    with opener(request, timeout=config.CT_TIMEOUT_S, context=context) as response:
        payload = response.read(config.CT_MAX_BYTES + 1)
    if len(payload) > config.CT_MAX_BYTES:
        raise ValueError("Certificate Transparency response exceeded the configured limit")
    rows = json.loads(payload.decode("utf-8"))
    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        for value in str(row.get("name_value", "")).splitlines():
            value = value.strip().lower().lstrip("*.").rstrip(".")
            if not value:
                continue
            try:
                host = normalize_host(value)
            except ValueError:
                continue
            if host == root or host.endswith("." + root):
                names.add(host)
            if len(names) >= config.MAX_DISCOVERED_ASSETS:
                return sorted(names)
    return sorted(names)


def _in_scope(hostname: str, domains: list[str]) -> bool:
    value = hostname.lower().rstrip(".")
    return any(value == root or value.endswith("." + root) for root in domains)


def monitor_authorization(auth_id: int, domain: str, domains: list[str]) -> dict:
    """Collect CT candidates for one verified authorization and persist sightings."""
    candidates = discover(domain)
    now = datetime.now(timezone.utc).isoformat()
    stored = 0
    with db.tx() as conn:
        for hostname in candidates:
            scope_status = "in_scope_candidate" if _in_scope(hostname, domains) else "candidate_requires_scope"
            conn.execute(
                """INSERT INTO ct_discoveries(authorization_id,hostname,source,scope_status,first_seen,last_seen,metadata_json)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(authorization_id,hostname,source) DO UPDATE SET
                     scope_status=excluded.scope_status,last_seen=excluded.last_seen""",
                (auth_id, hostname, "certificate_transparency", scope_status, now, now, "{}"),
            )
            stored += 1
    return {"authorization_id": auth_id, "candidate_count": len(candidates), "stored": stored, "checked_at": now}


def monitor_verified_authorizations() -> list[dict]:
    """Poll all active public authorizations; failures are isolated per authorization."""
    now = datetime.now(timezone.utc)
    with db.read() as conn:
        rows = conn.execute(
            "SELECT id,domain,expires_at,scope_json,lab_mode FROM authorizations WHERE status='verified'"
        ).fetchall()
    results = []
    for row in rows:
        try:
            if datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00")) <= now:
                continue
            if row["lab_mode"]:
                results.append({"authorization_id": row["id"], "skipped": "local_lab"})
                continue
            import json
            scope = json.loads(row["scope_json"] or "{}")
            domains = [str(item).lower().rstrip(".") for item in scope.get("domains", []) if item]
            results.append(monitor_authorization(row["id"], row["domain"], domains))
        except Exception as exc:
            results.append({"authorization_id": row["id"], "error": f"{type(exc).__name__}: {exc}"})
    return results
