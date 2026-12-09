# VULNEX Deployment Guide

## Production Configuration
- **VULNEX_ENV**: Must be set to `production`.
- **VULNEX_SECRET**: Must be a randomly generated string of at least 32 characters and set as an environment variable. The application will refuse to start otherwise (Req 1).
- **VULNEX_DB**: Database path (default is local, non-shared SQLite).
- **VULNEX_CORS_PROBE_ORIGINS**: Comma-separated list of authorized origins (Req 6).
- **VULNEX_LOGIN_LOCKOUT_THRESHOLD/SECONDS**: Configurable login failure limits (Req 2).

## Database Initialization and Migration
- Use `backend/vulnex_core/db.init()` to establish the schema.
- **Migration:** `users.token_version` is added via an idempotent `ALTER TABLE` in `db.init()` to support token revocation on legacy schemas (Req 8).
- **Safety:** All tests are run against a temporary `vulnex_copy.db` to prevent modification of the original production database (T1).

## Operational Security
- **Egress:** All outbound traffic MUST pass through `ScopedExecutor` (Req 10), which enforces DNS validation and ScopeGate rules (Req 11, 12). Only GET/HEAD/OPTIONS are allowed (detection-only).
- **Kill Switch:** The persistent kill switch (in `kill_switch` table) provides fail-closed egress control, enforced via `control.is_engaged()` before every network operation (Req 3).
- **Audit:** All critical state changes (login, kill switch engagement/disengagement, authorization verification) are recorded in `audit_log` with actor identity (Req 3).

## Worker Deployment
- Workers must load the kill switch state (`load_kill_switch_state()`) at startup to ensure immediate enforcement of persistence state.

## Backup and Restore
- SQLite backup is a simple file copy (`vulnex.db`). Restore involves replacing the file and running `db.init()`. (SQLite single-node limitation applies).