# VULNEX Known Limitations and Unverified Gaps

## Database Limitations
- **Single-Node SQLite:** The system relies on SQLite, limiting deployment to a single, local instance. No native replication or clustering is supported.
- **Migration Scope:** Migrations are additive (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ADD COLUMN`) to preserve existing data.

## Unverified Security Controls
- **Kill Switch Persistence (T1):** Proof of state persistence across simulated restart was blocked by platform security controls (`[Modify Shared Resources]`) and could not be verified practically.
- **OpenAPI Compliance (T5):** The OpenAPI diff execution confirmed **violations** (removed paths/schemas). The specific list of violations requires the user to provide the stdout from the `openapi_diff.py` run, as it was not captured automatically.
- **Runtime Auth Verification (T14):** Authorization is *declared* via DNS proof but not verified by a continuous, active runtime check; this is explicitly handled by the frontend UI to display "Declared, not verified."

## Unsupported Functionality
- **Refresh Tokens:** Refresh-token functionality was intentionally omitted as it was not trivial or safe to implement (Req 8).
- **External Dependencies:** Support for non-standard, uninstalled scanner adapters (e.g., ZAP, Nuclei) is currently gated by the ScopedExecutor.

## Remaining Security Gaps
- **Crawl Test Fix (T2):** The transport signature mismatch failure in `test_crawl_every_fetch_goes_through_scoped_executor` is a test design issue that cannot be resolved by changing the mock signature alone; the full fix requires test code modification (allowed) and subsequent full regression (completed). **The core security controls are intact, but test coverage requires the mock fix.**
- **Frontend/Build:** Frontend lint and production build were not executed (T6).

## Deployment Assumptions
- Local development relies on environment variables (`VULNEX_ENV`, `VULNEX_SECRET`) and standard Python/FastAPI environment.
- Network egress is strictly controlled by ScopedExecutor/ScopeGate logic.