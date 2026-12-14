# Known Limitations

## Analyst model

- Deterministic `local_rules` analysis is the default. Optional Ollama analysis requires a separately installed local Ollama server and configured model; it was not runtime-tested here.
- The Ollama endpoint is restricted to loopback. Requests include bounded, redacted evidence excerpts and the model output is schema-validated; invalid responses use the deterministic fallback. Model explanations do not establish findings and should be reviewed by an analyst.

## 2026-12-14 verification update

- Backend tests pass (109); frontend lint, 25 Vitest tests, and production build pass; extension policy tests pass (3). The backend and extension suites each emit two dependency deprecation warnings.
- A real browser session verified first-admin setup, sign-in, dashboard API connectivity, sign-out, and sign-in again using a temporary isolated database. The existing user database was not opened.
- A live browser-started assessment and result review were not verified in this session. The backend end-to-end lab assessment test passes, but that does not demonstrate runtime completion for every local setup or scanner.
- The product remains PS-08 partial. Dedicated remediation, threat-intelligence, and full approvals/operations workspaces are incomplete; external scanner execution remains optional or gated. Browser extension Chrome/Edge behavior and live Ollama behavior are not runtime-verified.
- The browser view was captured during inspection, but no screenshot file was exported.

## Item 18: CSP/Security Headers
- **Status**: Implemented in `frontend/next.config.js`
- Headers added: CSP, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, Permissions-Policy
- **CSP Limitation**: `script-src 'self' 'unsafe-inline'` is required by Next.js for inline scripts. This limits XSS protection because an attacker who injects a script tag could execute it.
- **Proposed Fix**: Implement nonce-based CSP with Next.js middleware or custom document to generate per-request nonces, removing `unsafe-inline`. This requires:
  1. Middleware to generate nonce and set `Content-Security-Policy` header dynamically
  2. Next.js `next.config.js` to use `scriptSrcNonce` or similar
  3. All inline scripts in React/Next.js components to use the nonce
- **Current State**: `unsafe-inline` remains; `unsafe-eval` is only present in development (not production).

## Item 9: CSRF Risk with LocalStorage Tokens
- Authentication tokens are stored in `window.localStorage`, which is exposed to XSS attacks.
- No CSRF protection is added since this is Bearer token auth (not cookie-based).
- **Risk**: If XSS exists, attackers can read the token from localStorage and make unauthorized requests.
- Mitigation: Content Security Policy (CSP) with `script-src 'self'` and `connect-src` restrictions.

## Item 8: Token Revocation Depends on Logout
- Token revocation relies on the `/api/v2/auth/logout` endpoint incrementing `token_version`.
- `token_version` is stored in SQLite and survives a process restart.
- Logout revokes access and extension-only tokens issued to the account; without logout, tokens remain valid until expiry or account disablement.

## Item 17: CSV Formula Injection
- **Status**: Implemented in `frontend/app/lib/csv.ts` (shared module) with `sanitizeCsvCell()` function
- The function prefixes cells starting with `=`, `+`, `-`, `@`, tab, or CR with a leading single quote `'` (U+0027, OWASP-recommended) to prevent Excel/Sheets formula execution
- Unit tests added in `frontend/app/dashboard/csv-sanitize.test.js` (20 tests passing)
- Used by both `page.tsx` (CSV export) and tests (imports from `../lib/csv`)

## Item 16: dangerouslySetInnerHTML
- Frontend uses React automatic escaping; NO `dangerouslySetInnerHTML` is used.
- All rendering goes through JSON parse/stringify with proper containment.

## Item 15: POST /api/scope/register Protection
- **Status**: Endpoint does not exist in the codebase
- No protection needed - the endpoint was never implemented

## Item 14: OpenAPI runtime_authorization_verified Labeling
- The OpenAPI spec has `runtime_authorization_verified` that should be labeled "declared, not verified" in the UI.
- **Status**: IMPLEMENTED - Added to backend Scope model (`authorization.py:35`) with default="declared", pattern validation. Frontend dashboard now shows Authorizations section with "declared, not verified" label for the runtime_authorization_verified field.

## Item 13: Crawl Scope Bounds
- Web crawl is limited to `CRAWL_MAX_PAGES` (default 20) via `config.py`.
- DNS pinning ensures every resolved IP is validated as public (not private/loopback).
- However, the crawl does not enforce per-request IP validation bounds beyond the initial resolver.

## Item 12: Server-Side URL Validation
- **Status**: Implemented and tested
- URL validation is enforced server-side via `ScopedExecutor.check_url()` / `ScopeGate.check_url()`
- Validates: scheme, hostname, port, CIDR/domain scope, path encoding, excluded paths
- Malformed URLs are rejected with appropriate error codes
- Test: `test_server_url_validation` covers 9 validation cases

## Item 11: DNS Answer Validation
- Every resolved IP is validated via `classify_ip()` to ensure it's public.
- Private/loopback/link-local IPs are rejected entirely.
- DNS resolution uses `dnspython` with a 5-second lifetime timeout.

## Item 10: Crawl Scope Enforcement
- Every crawl fetch goes through `ScopedExecutor` with `ScopeGate` authorization.
- Same-origin link following via `_safe_crawl_links()`.
- Blocked paths: logout, signout, unsubscribe, delete, remove, reset.
- Page limit: `CRAWL_MAX_PAGES` (default 20) from environment config.

## Item 9 (Duplicate): CSRF and Auth Storage
- Auth storage: JWT tokens stored in `localStorage`, sent via `Authorization: Bearer` header.
- No CSRF code added since this is not cookie-based auth.
- XSS risk for localStorage tokens documented above.

## Item 8: Password Policy
- Minimum password length: 12 characters (enforced in backend `router.py` and frontend `page.tsx`)
- Common-password denylist (NIST-style) includes: password, admin, root, test, guest, etc.
- Common passwords are rejected even if they meet the minimum length requirement.

## Item 7: Token Revocation
- Logout increments user's `token_version` in the database.
- New tokens after logout are invalidated; old tokens may briefly remain valid within their TTL.

## Item 6: Bootstrap-Admin Race Condition
- Concurrent bootstrap attempts are handled by SQLite `BEGIN IMMEDIATE` transactions.
- Only one bootstrap succeeds; the other receives HTTP 409 "Already bootstrapped".
- Test verified: `test_bootstrap_race_condition`.

## Item 5: Evidence Redaction
- Sensitive header names (25+ names) are redacted in evidence storage.
- URLs with query secrets are redacted via `_redact_url()`.
- CSV cell sanitization prevents formula injection.

## Item 5 (Duplicate): JWT Secret Enforcement
- `get_secret()` in `config.py` requires VULNEX_SECRET >= 32 chars in production mode.
- Auto-generates a secret in dev mode if not set.
- 4/4 JWT secret enforcement tests pass.

## Item 4: Login Throttling Persistence
- Login failures are persisted to SQLite `login_throttle` table.
- Per-normalized-username and per-client-IP buckets are stored in SQLite; the IP is taken from the ASGI connection, not an arbitrary forwarded header.
- A lockout does not extend while requests are blocked; the first failure after expiry starts a fresh counter. 429 responses include `Retry-After`.
- The local recovery tool clears only the named administrator bucket and supplied IP bucket and records the action in the audit chain.

## Browser companion

- Extension-only bearer tokens are backend-issued and limited to passive extension routes. They expire within 60 minutes; an authenticated VULNEX session must issue a fresh token.
- The extension validates content-script sender metadata, restricts its backend URL to loopback, caps offline observations, strips query strings server-side, and does not collect form values or cookies.
- Chrome/Edge end-to-end behavior is not yet runtime-verified. Tests cover the background origin guard and backend token/observation policy.

## Item 3: Kill Switch
- Global `threading.Event()` in `control.py`.
- `engage_kill_switch()` and `disengage_kill_switch()` record to DB with audit trail.
- ScopedExecutor checks the kill switch on every request.

## Item 2: CORS Multi-Origin Testing
- `CORS_PROBE_ORIGINS` lists 5 origins for multi-origin CORS testing.
- `run_cors_policy()` iterates through all origins.
- Test assertion updated to match multi-origin behavior.

## Item 1: Bootstrap-Admin Creation
- First admin created via `POST /api/v2/auth/bootstrap`.
- Only works while users table is empty (returns 409 if already bootstrapped).
- Race condition tested and handled via SQLite transactions.

# Change Log

| Date | Item | Description |
|---|---|---|
| 2026-12-08 | 1-18 | Phase 1 items implemented with failing-test-first approach |
| 2026-12-08 | docs/ | DEPLOYMENT.md and KNOWN_LIMITATIONS.md created |
| 2026-12-08 | 17 | CSV sanitization implemented with 20 unit tests |
| 2026-12-08 | 18 | CSP/security headers implemented in next.config.js |
| 2026-12-08 | 9 | Frontend password minLength updated to 12 (matches backend) |
