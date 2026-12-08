"""Hash-chained, append-only audit log. Each entry commits to the previous entry's hash,
so editing or deleting any past row breaks verification from that point on."""
import hashlib
import json

from . import db
from .util import iso

GENESIS = "0" * 64


def _digest(prev: str, ts: str, actor: str, action: str, detail_json: str) -> str:
    return hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{detail_json}".encode()).hexdigest()


def append(actor: str, action: str, detail: dict | None = None, conn=None) -> str:
    """Append an entry. Pass `conn` when already inside db.tx() (never open a 2nd writer)."""
    if conn is None:
        with db.tx() as c:
            return append(actor, action, detail, c)
    row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else GENESIS
    ts = iso()
    detail_json = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"), default=str)
    h = _digest(prev, ts, str(actor), action, detail_json)
    conn.execute(
        "INSERT INTO audit_log(ts,actor,action,detail_json,prev_hash,hash) VALUES (?,?,?,?,?,?)",
        (ts, str(actor), action, detail_json, prev, h),
    )
    return h


def verify_chain() -> dict:
    with db.read() as c:
        rows = c.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    prev = GENESIS
    for r in rows:
        if r["prev_hash"] != prev or r["hash"] != _digest(
            prev, r["ts"], r["actor"], r["action"], r["detail_json"]
        ):
            return {"ok": False, "entries": len(rows), "first_bad_id": r["id"], "head": None}
        prev = r["hash"]
    return {"ok": True, "entries": len(rows), "first_bad_id": None, "head": prev}


def list_entries(limit: int = 100, offset: int = 0) -> list[dict]:
    with db.read() as c:
        rows = c.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
        ).fetchall()
    return [dict(r) for r in rows]
