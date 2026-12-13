"""SQLite persistence (stdlib sqlite3). Schema is plain SQL so it ports to Postgres."""
import sqlite3
import unicodedata
from contextlib import contextmanager
from pathlib import Path

from . import config

_db_path: Path = config.DEFAULT_DB


def configure(path) -> None:
    global _db_path
    _db_path = Path(path)


def connect() -> sqlite3.Connection:
    _db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_db_path, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


@contextmanager
def tx():
    """Write transaction (BEGIN IMMEDIATE) - serialises writers, which the audit chain needs."""
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


@contextmanager
def read():
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  username_norm TEXT,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  token_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_throttle(
  username TEXT NOT NULL,
  ip TEXT NOT NULL,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (username, ip)
);
CREATE INDEX IF NOT EXISTS login_throttle_ip ON login_throttle(ip, username);
CREATE TABLE IF NOT EXISTS kill_switch(
  id INTEGER PRIMARY KEY CHECK (id = 1),
  engaged INTEGER NOT NULL DEFAULT 0,
  engaged_at TEXT,
  engaged_by TEXT,
  reason TEXT
);
CREATE TABLE IF NOT EXISTS extension_observations(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  origin TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id),
  observation_json TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'browser_extension',
  confidence TEXT NOT NULL DEFAULT 'client_reported',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authorizations(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  requested_by INTEGER NOT NULL REFERENCES users(id),
  token TEXT NOT NULL,
  status TEXT NOT NULL,              -- pending | verified | revoked
  method TEXT,                       -- dns_txt | well_known | lab_attestation
  verified_at TEXT,
  expires_at TEXT NOT NULL,
  scope_json TEXT NOT NULL,
  allowed_classes_json TEXT NOT NULL,
  rate_limit_rps REAL NOT NULL,
  lab_mode INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS scan_jobs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  authorization_id INTEGER NOT NULL REFERENCES authorizations(id),
  target_url TEXT NOT NULL,
  state TEXT NOT NULL,
  checks_json TEXT NOT NULL,
  impact_class TEXT NOT NULL,
  requested_by INTEGER NOT NULL REFERENCES users(id),
  approvals_json TEXT NOT NULL DEFAULT '[]',
  plan_json TEXT NOT NULL,
  coverage_json TEXT NOT NULL DEFAULT '[]',
  pause_requested INTEGER NOT NULL DEFAULT 0,
  requests_made INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS job_stages(
  job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  stage_key TEXT NOT NULL,
  status TEXT NOT NULL,
  tool TEXT,
  started_at TEXT,
  finished_at TEXT,
  summary_json TEXT NOT NULL DEFAULT '{}',
  error TEXT,
  PRIMARY KEY(job_id, stage_key)
);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  hostname TEXT NOT NULL,
  asset_type TEXT NOT NULL,
  source TEXT NOT NULL,
  scope_status TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL,
  UNIQUE(job_id, hostname, asset_type, source)
);
CREATE TABLE IF NOT EXISTS ct_discoveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  authorization_id INTEGER NOT NULL REFERENCES authorizations(id) ON DELETE CASCADE,
  hostname TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'certificate_transparency',
  scope_status TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  UNIQUE(authorization_id, hostname, source)
);
CREATE INDEX IF NOT EXISTS ct_discovery_auth_time ON ct_discoveries(authorization_id, last_seen);
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY,
  job_id INTEGER NOT NULL REFERENCES scan_jobs(id),
  tool TEXT NOT NULL,
  request_json TEXT NOT NULL,
  response_json TEXT NOT NULL,
  body_excerpt TEXT NOT NULL,
  body_sha256 TEXT NOT NULL,
  evidence_hash TEXT NOT NULL,
  captured_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_records(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  method TEXT NOT NULL,
  url TEXT NOT NULL,
  status INTEGER NOT NULL,
  content_type TEXT,
  request_json TEXT NOT NULL,
  response_json TEXT NOT NULL,
  body_excerpt TEXT NOT NULL,
  captured_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS traffic_job_time ON traffic_records(job_id, captured_at, id);
CREATE INDEX IF NOT EXISTS traffic_job_status ON traffic_records(job_id, status);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES scan_jobs(id),
  check_id TEXT NOT NULL,
  asset TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  cwe TEXT,
  owasp TEXT,
  description TEXT NOT NULL,
  remediation TEXT NOT NULL,
  confidence TEXT NOT NULL,
  cvss_v4_vector TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  evidence_id TEXT NOT NULL REFERENCES evidence(id),
  first_seen TEXT NOT NULL,
  UNIQUE(job_id, check_id, asset, title)
);
CREATE TABLE IF NOT EXISTS finding_evidence(
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  attached_at TEXT NOT NULL,
  PRIMARY KEY(finding_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS finding_fingerprints(
  job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  PRIMARY KEY(job_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
"""


def init() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        # Ensure kill_switch has the singleton row (id=1) for fail-closed default
        conn.execute("INSERT OR IGNORE INTO kill_switch (id, engaged) VALUES (1, 0)")
        user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
        if "token_version" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0")
        if "username_norm" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN username_norm TEXT")
        for user_row in conn.execute("SELECT id, username, username_norm FROM users").fetchall():
            normalized = unicodedata.normalize("NFKC", user_row["username"]).strip().casefold()
            if user_row["username_norm"] != normalized:
                conn.execute("UPDATE users SET username_norm=? WHERE id=?", (normalized, user_row["id"]))
        conn.execute("CREATE INDEX IF NOT EXISTS users_username_norm ON users(username_norm)")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan_jobs)")}
        if "pause_requested" not in columns:
            conn.execute("ALTER TABLE scan_jobs ADD COLUMN pause_requested INTEGER NOT NULL DEFAULT 0")
        finding_columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)")}
        if "cvss_v4_vector" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN cvss_v4_vector TEXT")
    finally:
        conn.close()
    # Load kill switch state on startup
    from .control import load_kill_switch_state
    load_kill_switch_state()
