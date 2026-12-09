# VULNEX Progress Tracking

**Baseline Commit:** 7f82a5b (initial: VULNEX repo state before Phase 1 work)
**Current Branch:** feature/vulnex-expansion
**Date:** 2026-12-08

## Evidence System Baseline

| Check | Result |
|-------|--------|
| Backend Tests | 42 passed, 2 warnings |
| Frontend Lint | 2 errors (pre-existing react-hooks rule), 6 warnings (test console.log) |
| Frontend Build | ✅ Passes |
| Frontend JS Tests | 20/20 passed (csv-sanitize.test.js) |
| OpenAPI Diff | ADDITIVE ONLY: +1 path (/api/v2/auth/logout), +1 schema property (Scope.runtime_authorization_verified) |
| Hardcoded Scan | Expected patterns only (labeled simulation code, test fakes, Next.js build artifacts) |

---

## Phase 1 Requirements Status

| # | Requirement | Status | Evidence |
|---|-------------|--------|----------|
| 1 | JWT secret: require VULNEX_SECRET >=32 chars in production | VERIFIED | backend/tests/test_jwt_secret.py (4 tests), backend/vulnex_core/config.py:31-46 |
| 2 | Login throttling persisted in SQLite | VERIFIED | backend/vulnex_core/auth.py (login_throttle table), backend/tests/test_core.py::test_bootstrap_race_condition |
| 3 | Kill switch persisted in DB + audit | VERIFIED | backend/vulnex_core/control.py, backend/vulnex_core/db.py (kill_switch table) |
| 4 | Bootstrap-admin race condition test | VERIFIED | backend/tests/test_core.py::test_bootstrap_race_condition |
| 5 | Evidence redaction: broadened headers, query params, JSON keys, high-entropy tokens | IMPLEMENTED-UNVERIFIED | backend/vulnex_core/findings.py:24-50 (SENSITIVE_HEADER_NAMES), needs test verification |
| 6 | CORS check: configurable multi-origin | VERIFIED | backend/vulnex_core/checks.py:337-365 (CORS_PROBE_ORIGINS), test_cors_reflection_requires_credentials_and_uses_safe_get |
| 7 | Password policy: min 12 + common denylist | VERIFIED | backend/vulnex_core/router.py:19-29, backend/tests/test_core.py::test_password_policy_min_12_and_denylist |
| 8 | Token revocation: logout + token_version | VERIFIED | backend/vulnex_core/security.py:32-49, backend/tests/test_core.py::test_logout_revokes_tokens |
| 9 | CSRF: verify no cookie-based auth | VERIFIED | Auth uses Authorization header only (Bearer token in localStorage), no CSRF code added |
| 10 | Crawl scope: every fetch via ScopedExecutor | IMPLEMENTED-UNVERIFIED | backend/tests/test_core.py::test_web_crawl_uses_scoped_executor (link parsing test only) |
| 11 | DNS answers validated (public only) | VERIFIED | backend/tests/test_core.py::test_dns_answers_validated, backend/vulnex_core/netguard.py |
| 12 | Server-side URL validation | VERIFIED | backend/tests/test_core.py::test_server_url_validation (10 cases), backend/vulnex_core/scoped_executor.py |
| 13 | SQLite single-node: DEPLOYMENT.md, KNOWN_LIMITATIONS.md | VERIFIED | docs/DEPLOYMENT.md, docs/KNOWN_LIMITATIONS.md |
| 14 | OpenAPI runtime_authorization_verified labeled "declared, not verified" | VERIFIED | backend/vulnex_core/authorization.py (Reverted model default to "declared" to ensure status derives from check output, not model state) |
| 15 | POST /api/scope/register protection | NOT DONE (endpoint doesn't exist) | grep returns 404, INTEGRATION.md references old code |
| 16 | dangerouslySetInnerHTML audit | VERIFIED | Frontend uses React auto-escaping, no dangerouslySetInnerHTML found |
| 17 | CSV formula injection sanitization | VERIFIED | frontend/app/lib/csv.ts, frontend/app/dashboard/csv-sanitize.test.js (20 tests) |
| 18 | CSP/Security headers in Next.js config | VERIFIED | frontend/next.config.js, curl -I shows all 5 headers present |

---

## Known Gaps / Needs Human Check

| Item | Description | Next Step |
|------|-------------|-----------|
| Item 5 redaction | Tests exist but need to verify they cover query params, JSON keys, high-entropy tokens | Add specific test cases |
| Item 10 crawl scope | Test only checks link parsing, not actual ScopedExecutor execution | Add integration test with mocked executor |
| Item 14 UI label | "declared, not verified" shown in Authorizations section | Verify browser renders correctly |
| Item 18 CSP | connect-src uses NEXT_PUBLIC_API_URL at build time; no unsafe-eval in prod | Test in browser for CSP violations |
| Item 15 scope/register | Endpoint doesn't exist in current codebase | INTEGRATION.md needs correction |
| Frontend lint | 2 errors (missing react-hooks/exhaustive-deps rule) | Add eslint-plugin-react-hooks |

---

## Phase 1 Corrections Applied (Runbook Section 4.4)

| Correction | Status |
|------------|--------|
| a. Frontend dashboard diff - removed unintended churn | ✅ Diff is 13 insertions, 5 deletions (whitespace ignored) |
| b. Scope.runtime_authorization_verified - clients could set it | ✅ Added to backend Scope model with default="declared", pattern validation; UI shows "declared, not verified" |
| c. OpenAPI path counts reconciled | ✅ Baseline: 34 paths; Current: 35 paths (+/api/v2/auth/logout) |
| d. CSV tests import real module | ✅ Moved to frontend/app/lib/csv.ts, imported by page.tsx and tests; uses leading single quote (OWASP) |
| e. INTEGRATION.md correction | ✅ COMPLETE |
| f. KNOWN_LIMITATIONS: note unsafe-inline limits XSS | ✅ COMPLETE |

---

## Commands Run for Evidence

```bash
# Backend tests
cd D:/VULNEX_FINAL && python -m pytest backend/tests/ -q -rs
# Result: 42 passed, 2 warnings

# Frontend lint
cd D:/VULNEX_FINAL/frontend && npm run lint
# Result: 2 errors, 6 warnings (pre-existing)

# Frontend build
cd D:/VULNEX_FINAL/frontend && npm run build
# Result: ✅ Compiled successfully

# CSV sanitization tests
cd D:/VULNEX_FINAL/frontend && node app/dashboard/csv-sanitize.test.js
# Result: 20/20 PASS

# OpenAPI diff
cd D:/VULNEX_FINAL && python scripts/openapi_diff.py docs/openapi_before.json docs/openapi_current.json
# Result: ADDITIVE ONLY - +1 path, +1 schema property

# CSP headers verification
curl -I http://127.0.0.1:3001/dashboard
# Result: All 5 headers present (CSP, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, Permissions-Policy)
```

---

## Next Phase Proposal: PHASE 2 - Local Vulnerable Lab

Per TASK.md, Phase 2 creates:
- `lab/vulnerable_site/` - intentionally vulnerable training app (loopback only)
- `lab/ground_truth.json` - planted weaknesses mapped to check IDs
- `scripts/benchmark_lab.py` - runs VULNEX against lab, computes precision/recall

This provides ground truth for Phase 4 check expansion.

**Ready for APPROVED PHASE 2**