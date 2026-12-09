import json
from datetime import datetime, timezone, timedelta

from vulnex_core import ct_monitor, db, init_core


class _Response:
    def __init__(self, payload): self.payload = payload
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, limit): return self.payload[:limit]


def test_ct_names_are_scope_filtered(monkeypatch):
    payload = json.dumps([
        {"name_value": "example.com\napi.example.com\n*.WEB.example.com"},
        {"name_value": "example.net\napi.example.com"},
    ]).encode()
    monkeypatch.setattr(ct_monitor.config, "CT_MAX_BYTES", 10000)
    names = ct_monitor.discover("example.com", opener=lambda *args, **kwargs: _Response(payload))
    assert names == ["api.example.com", "example.com", "web.example.com"]


def test_ct_monitor_persists_scope_status(tmp_path, monkeypatch):
    init_core(tmp_path / "ct.db")
    expires = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    with db.tx() as conn:
        conn.execute("INSERT INTO users(username,pw_hash,role,created_at) VALUES ('u','x','user',datetime('now'))")
        conn.execute("""INSERT INTO authorizations(domain,requested_by,token,status,method,verified_at,expires_at,scope_json,allowed_classes_json,rate_limit_rps,lab_mode,created_at)
                       VALUES ('example.com',1,'t','verified','dns_txt',datetime('now'),?, ?, '[]', 1, 0, datetime('now'))""",
                     (expires, json.dumps({"domains": ["example.com"]})))
    monkeypatch.setattr(ct_monitor, "discover", lambda _domain: ["api.example.com", "outside.test"])
    result = ct_monitor.monitor_authorization(1, "example.com", ["example.com"])
    assert result["stored"] == 2
    with db.read() as conn:
        rows = conn.execute("SELECT hostname,scope_status FROM ct_discoveries ORDER BY hostname").fetchall()
    assert [(row["hostname"], row["scope_status"]) for row in rows] == [
        ("api.example.com", "in_scope_candidate"), ("outside.test", "candidate_requires_scope")
    ]
