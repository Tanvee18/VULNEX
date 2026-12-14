# VULNEX implementation audit

This report reflects the current repository state and commands actually run. It does not treat generated documentation as proof of execution.

| Phase | Status | Evidence |
|---|---|---|
| 1. Security remediation | DONE for the implemented scope | Backend suite: 79 passed. Persistent throttle, fail-closed kill switch, token-version checks, migration, redaction, URL/DNS scope tests are exercised. |
| 2. Local vulnerable lab | PARTIAL | `lab/vulnerable_site/app.py` is loopback-only and smoke-tested; `ground_truth.json` and benchmark script exist. Full VULNEX precision/recall run still requires creating an authorized job against the lab. |
| 3. CVSS v3.1 + v4 | DONE for supported scoring paths | `tests/test_cvss.py` and CVSS v4 reference-runner tests pass. CVSS v4 vectors can be assigned per finding and are included in JSON/Markdown reports; contextual priority remains a separate score. |
| 4. Detection checks | PARTIAL | Registry contains 9 real checks, including a lab-only safe-validation profile with reflected-XSS, inert SQLi error-signal, disclosure, JWT, and SSRF-simulation probes; the requested ~30-check expansion is not complete. Certificate Transparency discovery is implemented as a passive discovery source, not a vulnerability check. |
| 5. Static tools | PARTIAL | Offline inventory and Bandit adapter exist; Semgrep/secrets/dependency normalization and UI are not complete. |
| 6. Platform features | PARTIAL | Existing traffic/drift/repeater workbench remains; SARIF and Markdown export, contextual risk scoring, capability reporting, and opt-in loopback-only Ollama explanations are implemented. Signed receipts, fix verification, and clustering remain incomplete. Ollama runtime behavior depends on a local server and model and was not verified in this run. |
| 7. Browser companion | PARTIAL | MV3 passive extension, authorization-gated observation endpoint, server-side header redaction, authenticated dashboard observation health/listing, and bounded persisted retry queue exist; browser E2E was not run. |
| 8. Extras | PARTIAL | SARIF and Markdown exports are implemented from persisted findings; PDF is available through dashboard print-to-PDF. Full receipt verification is not implemented. |

## Verification

- Backend: `python -m pytest -q` → 79 passed.
- Frontend: `npm run build` → production build passed.
- Frontend lint: exits successfully with warnings only; warnings are existing React hook/style warnings, not suppressed errors.
- OpenAPI: `scripts/openapi_diff.py` reports additive-only changes: extension authorization/observation, SARIF report, logout, and added request fields.
- Lab smoke test: loopback server returned the lab banner and fake `.env` fixture; no public target was contacted.

## Known gaps

ZAP remains unavailable until its Docker image is present and explicitly enabled. Nuclei has a Docker adapter and a reviewed-template boundary, but remains opt-in. CT monitoring supports bounded per-assessment discovery and optional worker polling via `VULNEX_CT_POLL_S`; it is passive inventory and never auto-scans candidates. Confirmed SQLi and cross-user BOLA validation, AI analysis, signed receipts, fix verification, root-cause clustering, and the full 30-check registry are not claimed as complete. The lab-only validation profile covers reflected XSS, one inert SQLi error-signal candidate, unauthenticated API disclosure, JWT configuration, and the lab's SSRF simulation using harmless GET probes; it is not a general exploit engine. The static adapter only runs local analysis and returns unavailable when a binary is missing. The extension has not had Chrome or Edge end-to-end testing. Completed/failed/cancelled jobs are intentionally separated into the authenticated `/history` page; the dashboard shows only active work and the newest completed result.

## 2026-12-13 release-readiness verification

This verification supersedes the older test counts above where counts differ. The task began with a pre-existing dirty working tree; these results are for the current files after the targeted stabilization changes.

| Check | Command or procedure | Result |
|---|---|---|
| Backend suite | `backend\.venv\Scripts\python.exe -m pytest tests -q` | 98 passed; two dependency deprecation warnings (`python_multipart` import name and Starlette `BlockingPortal`) |
| Extension suite | `backend\.venv\Scripts\python.exe -m pytest tests\extension -v` | 3 passed; same two deprecation warnings |
| Frontend lint | `npm.cmd run lint` | Passed, no warnings |
| Frontend tests | `npx.cmd vitest run` | 2 files and 15 tests passed |
| Frontend build | `npm.cmd run build` | Passed with Next.js 16.4.6 |
| Dependency audit | `npm.cmd audit` | 0 vulnerabilities after compatible, non-forced lockfile updates |
| Backend runtime smoke | Uvicorn + HTTP client against a temporary DB | Startup/shutdown, health/docs/OpenAPI, CORS, bootstrap/login/logout/revocation, one scoped scan against local VULNEX `/health`, reports, tools, audit-chain verification, and kill-switch engage/disengage passed. The project DB was not opened. |

The runtime smoke used only a unique temporary SQLite database and a local target. The actual browser UI and Chrome/Edge extension popup were not visually inspected; Edge input was detected during inspection, so the session was left untouched. No screenshot files were captured. Ollama was not available locally (no listener on 11434 and no `ollama` executable); mocked success, timeout, unavailable, invalid-schema, evidence-reference, and disabled-provider paths are covered by tests. The npm advisory service reported zero vulnerabilities. No commit was created.

## Current release assessment

The backend, frontend build/lint/unit tests, and security dependency audit pass. VULNEX is suitable for a controlled local demonstration after the operator follows the documented startup and worker commands. It is **not production-ready**: the localStorage bearer-token design remains exposed to same-origin XSS, CSP still includes `unsafe-inline`, the browser extension has not had a Chrome/Edge E2E run, live Ollama operation was not checked, optional scanners remain gated, and multi-user durable job coordination is not implemented. The current Git tree is dirty and contains unrelated pre-existing changes and local untracked files; review and stage only intentionally selected files before any commit.

## 2026-12-14 follow-up verification

The counts and browser statements in the 2026-12-13 section above are historical and superseded by this update:

| Check | Result |
|---|---|
| Backend tests | 109 passed; two dependency deprecation warnings. |
| Extension policy tests | 3 passed; two dependency deprecation warnings. |
| Frontend lint | Passed with no warnings. |
| Vitest | 25 tests passed across 3 files. |
| Next.js production build | Passed. |
| Browser runtime | On a temporary isolated SQLite database, the browser first-run administrator form created a temporary account, sign-in reached the API and showed “API connected,” dashboard rendered, sign-out returned to login, and sign-in worked again. No real user database was changed. |
| Assessment execution in browser | Not run. Backend end-to-end lab scan test passes, but a live browser-started assessment and persisted result page were not verified in this session. |
| Screenshot artifact | The browser was visually inspected, but computer-use screenshots were not exported as files. |

The PS-08 matrix remains partial. In particular, the full requested enterprise information architecture, dedicated remediation/threat-intelligence/approval workflows, cross-user BOLA verification, and several gated integrations are not complete. Do not interpret the login/dashboard browser check as full product or release acceptance.
