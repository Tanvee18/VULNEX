# VULNEX PS-08 compliance matrix

This matrix describes the current implementation honestly. Statuses use the requested vocabulary: **Implemented and verified**, **Implemented but not runtime-verified**, **Partial**, **Unavailable**, and **Planned**. Automated tests and runtime checks are distinguished below; a test pass does not imply browser or production verification. A skipped stage is included in assessment reports under `not_tested`.

## External attack surface management

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Authorization and scope enforcement | Implemented and verified | `backend/vulnex_core/netguard.py`, `authorization.py`, `scoped_executor.py`; backend tests and local API smoke | Every request is rechecked against verified authorization, domain/IP scope, ports, rate limit, and kill switch. |
| Subdomain enumeration | Partial | `tool_adapters.py`, `jobs.py` passive discovery stage | Subfinder/Amass are passive candidate sources only; binaries must be installed and candidates are never scanned automatically. |
| Certificate Transparency monitoring | Implemented and verified | `backend/vulnex_core/ct_monitor.py`, `tests/test_ct_monitor.py` | Scope-filtered, bounded CT lookup for public domains; optional worker scheduling uses `VULNEX_CT_POLL_S`; private/IP lab targets are excluded. |
| Port and service discovery | Implemented and verified | Nmap adapter and Surface Scout fallback; scanner adapter tests | Nmap uses only literal IPs and explicitly authorized ports, with light service detection and no OS/NSE probing. |
| Technology detection | Implemented and verified | Traffic technology hints in `traffic.py` and dashboard | Passive headers, cookies, response body, and script hints only; no intrusive fingerprinting. |
| Web crawling and endpoint inventory | Implemented and verified | `run_web_crawl`, traffic site map, `traffic-panel.tsx` | Bounded same-origin GET crawl; forms and state-changing methods are not submitted. |
| OpenAPI/Swagger discovery | Implemented and verified | `run_api_spec_discovery`, API replay stage | Common in-scope paths are fetched and bounded GET operations can be replayed. External `servers` references are not followed. |

## Vulnerability assessment

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Security headers and cookies | Implemented and verified | `run_security_headers`, core tests | Passive response analysis. |
| TLS configuration | Implemented and verified | `run_tls_configuration`, core tests | Certificate validation and bounded TLS metadata; no destructive TLS testing. |
| Sensitive file exposure | Implemented and verified | `run_exposed_files`, core tests | Small configured path list, GET only, with excluded-path handling. |
| HTTP method posture | Implemented and verified | `run_http_method_posture` | OPTIONS analysis; PUT/DELETE/TRACE are not sent. |
| CORS policy | Implemented and verified | `run_cors_policy` | Bounded GET requests with configured Origin values. |
| Nuclei | Implemented but not runtime-verified | Docker adapter, reviewed template pack, tool inventory | Requires Docker, `VULNEX_ENABLE_NUCLEI=true`, and an explicit reviewed template directory. |
| OWASP ZAP | Implemented but not runtime-verified | Docker baseline adapter and capability matrix | Requires the ZAP image and isolated worker runtime; skipped stages are reported honestly. |

## Safe validation

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Reflected XSS | Implemented and verified | `validation.py`, `tests/test_validation.py` | Harmless random marker over GET; only an explicitly attested lab authorization enables it. |
| SQL injection | Partial | `validation.py`, validation tests | One inert quote GET probe detects database error signatures. It does not confirm exploitability, bypass authentication, alter data, or use time delays. |
| BOLA/BFLA | Partial | OpenAPI candidate logic in `checks.py` | `{id}` operations lacking declared auth are reported as candidates. Cross-user confirmation requires approved test identities and is not automated. |
| JWT weaknesses | Implemented and verified | `validation.py`, JWT tests | Reads a lab-provided token and checks algorithm/expiry configuration; it does not forge tokens or brute-force secrets. |
| SSRF | Partial | `validation.py` | Detects only the bundled training-lab simulation; never probes real internal services. |

## Processing, prioritization, and output

| PS-08 requirement | Status | Evidence |
|---|---|---|
| Deduplication and fingerprinting | Implemented and verified | `findings.py` stable fingerprints and evidence aggregation |
| Evidence and redaction | Implemented and verified | Evidence storage, request/response redaction, traffic log |
| Confidence and CWE/OWASP mapping | Implemented and verified | Finding drafts and report serializers |
| Contextual risk prioritization | Implemented and verified | `contextual_risk_details`; dashboard and Markdown report show factors/defaults |
| CVSS v3.1 estimate | Implemented and verified | `cvss.py`, reference-vector tests |
| CVSS v4.0 | Implemented and verified | FIRST MacroVector reference algorithm, explicit scoring endpoint, and reference-vector tests |
| JSON/SARIF/Markdown reports | Implemented and verified | `/api/v2/jobs/{id}/report`, `/report/sarif`, `/report/markdown` |
| “What was not tested” transparency | Implemented and verified | Coverage summary, skipped stages, `not_tested` report section |
| Extension observations | Implemented and verified | `extension/`, authenticated observation endpoints | Passive, authorization-gated collection only; observations are not silently converted into findings. |

## Operations, identity, and frontend structure

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Administrator-managed users and roles | Implemented and verified | `POST/GET /api/v2/auth/users`, `frontend/app/dashboard/account/page.tsx`, `backend/tests/test_auth_login.py` | Only authenticated administrators can create or list accounts; the list never returns password hashes. |
| User password changes | Implemented and verified | `POST /api/v2/auth/change-password`, `security.hash_password`, `token_version`, `backend/tests/test_auth_login.py` | Requires the current password, stores a scrypt hash, records an audit event, and revokes existing sessions. |
| First administrator setup | Implemented and verified | `POST /api/v2/auth/bootstrap`, login experience and bootstrap tests | Available only while the user table is empty; no default credentials or public sign-up. |
| Functional application navigation | Partial | `frontend/app/dashboard/navigation.tsx`; `/dashboard/attack-surface`, `/dashboard/traffic`, `/dashboard/findings`, `/history`, `/dashboard/account` | Attack surface, traffic, findings, history, and account security use dedicated routes. Assessment creation, job controls, scanner inventory, and authorization management still share Overview. |
| Complete PS-08 enterprise information architecture | Partial | Existing dashboard and dedicated routes listed above | Dedicated remediation, threat-intelligence, approval, and export-center routes are not implemented; the remaining Overview sections still need extraction. |

## Verification snapshot

## Verification snapshot — 2026-12-14

| Requirement | Status | Evidence | Runtime scope or limitation |
|---|---|---|---|
| Backend regression suite | Implemented and verified | `backend\\.venv\\Scripts\\python.exe -m pytest tests -q`: 109 passed | Two dependency deprecation warnings; suite is not a production deployment check. |
| Extension policy tests | Implemented and verified | `backend\\.venv\\Scripts\\python.exe -m pytest tests\\extension -v`: 3 passed | Browser extension itself was not loaded into Chrome/Edge. |
| Frontend lint/tests/build | Implemented and verified | `npm.cmd run lint`; `npx.cmd vitest run` (25 tests); `npm.cmd run build` | Lint clean, all tests passed, production build passed. |
| Local API and dashboard startup | Implemented and verified | Temporary isolated runtime: health/docs HTTP 200, CORS preflight HTTP 200, dashboard route HTTP 200 | Temporary database only; no user database opened. |
| First-admin setup, login, logout | Implemented and verified | Browser flow against temporary isolated database; dashboard showed API connected | Temporary generated account only; no credentials retained or reported. |
| Assessment results from real worker | Implemented but not runtime-verified in this browser session | Backend E2E test `test_end_to_end_lab_scan` passes; worker is separately tested | No full live browser assessment was started; scanner/network behavior depends on authorization and installed tools. |
| Full PS-08 enterprise completion | Partial | Existing routes, capability matrix, API and test evidence above | Remediation, threat-intelligence, full approvals/operations pages, complete API authorization testing and several requested features remain incomplete or gated. |

External dependencies remain environment-specific; use `/api/v2/tools` and `/api/v2/capabilities` on the target installation before claiming a scanner ran. Browser UI was visually inspected during the local login/dashboard flow, but no screenshot file was exported from the computer-use capture.

