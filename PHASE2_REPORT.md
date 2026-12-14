# VULNEX Phase 2 Verification Addendum

Updated 2026-12-13 to correct stale and unsupported claims in the earlier draft. This report distinguishes backend/unit tests from browser-based verification.

## Browser companion

- `extension/content.js` collects script metadata only; it does not read form values or cookies.
- `extension/background.js` derives content-script origin from Chrome sender metadata, requires the top-level frame and matching page URL, sends only for backend-authorized origins, and limits the configured backend to loopback.
- VULNEX issues a short-lived extension-only JWT. The token cannot access regular authenticated API routes, is invalidated by account logout/token-version changes, and is never generated locally by the extension.
- The backend requires that extension token for authorization checks and observation submissions, stores only allowed response headers, removes URL query/fragment data, and discards forms/cookie names.
- Offline queue size is capped at 50. Expired credentials stop collection; a user must issue a fresh token from an authenticated VULNEX session.

## Verification performed

`.\backend\.venv\Scripts\python.exe -m pytest tests\extension -v`:

```text
3 passed, 2 warnings
```

The extension tests exercise the backend-issued token boundary, route restriction, observation redaction, background sender-origin validation, and the no-fabricated-token expiry behavior. The broader backend suite includes the extension route redaction test.

Chrome/Edge extension installation and popup interaction were not performed. The test does not claim browser end-to-end coverage. No screenshot artifacts exist in `docs/screenshots/`; an earlier draft incorrectly claimed that they had been captured. Browser inspection was stopped when user input was detected in the active Edge window.

## Current full verification snapshot

- Backend: `backend\.venv\Scripts\python.exe -m pytest tests -q` → **98 passed, 2 third-party deprecation warnings**.
- Extension: `backend\.venv\Scripts\python.exe -m pytest tests\extension -v` → **3 passed, 2 third-party deprecation warnings**.
- Frontend lint: `npm.cmd run lint` → **passed, no warnings**.
- Frontend unit tests: `npx.cmd vitest run` → **2 files, 15 tests passed**.
- Frontend production build: `npm.cmd run build` → **passed**.
- `npm.cmd audit` → **0 vulnerabilities** after compatible, non-forced lockfile updates.
- Backend runtime smoke: started and stopped Uvicorn in-process on `127.0.0.1:8100`, verified health/docs/OpenAPI/CORS, authentication and revocation, a scoped scan against the local VULNEX health endpoint, report/tool/audit endpoints, and kill-switch controls. A unique temporary SQLite database was used; the project database was not opened.

## Release status

The phase is not declared fully complete. Browser UI/extension end-to-end behavior and screenshot capture remain unverified. See `docs/FINAL_PROJECT_REPORT.md` and `docs/KNOWN_LIMITATIONS.md` for current limits. The working tree is not clean and includes unrelated pre-existing edits and untracked local files; nothing was committed.
