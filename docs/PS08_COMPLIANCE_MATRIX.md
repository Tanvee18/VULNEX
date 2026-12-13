# VULNEX PS-08 compliance matrix

This matrix describes the current implementation honestly. **Implemented** means the behavior exists in the repository and is covered by automated tests. **Partial** means a safe candidate or bounded adapter exists but the requested full capability is intentionally not performed. **Unavailable** means the dependency or evaluator is not present. A skipped stage is included in assessment reports under `not_tested`.

## External attack surface management

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Authorization and scope enforcement | Implemented | `backend/vulnex_core/netguard.py`, `authorization.py`, `scoped_executor.py`; core regression suite | Every request is rechecked against the verified authorization, domain/IP scope, ports, rate limit, and kill switch. |
| Subdomain enumeration | Partial | `tool_adapters.py`, `jobs.py` passive discovery stage | Subfinder/Amass are passive candidate sources only; binaries must be installed and candidates are never scanned automatically. |
| Certificate Transparency monitoring | Implemented | `backend/vulnex_core/ct_monitor.py`, `tests/test_ct_monitor.py` | Scope-filtered, bounded CT lookup for public domains; optional worker scheduling uses `VULNEX_CT_POLL_S`; private/IP lab targets are excluded. |
| Port and service discovery | Implemented | Nmap adapter and Surface Scout fallback; scanner adapter tests | Nmap uses only literal IPs and explicitly authorized ports, with light service detection and no OS/NSE probing. |
| Technology detection | Implemented | Traffic technology hints in `traffic.py` and dashboard | Passive headers, cookies, response body, and script hints only; no intrusive fingerprinting. |
| Web crawling and endpoint inventory | Implemented | `run_web_crawl`, traffic site map, `traffic-panel.tsx` | Bounded same-origin GET crawl; forms and state-changing methods are not submitted. |
| OpenAPI/Swagger discovery | Implemented | `run_api_spec_discovery`, API replay stage | Common in-scope paths are fetched and bounded GET operations can be replayed. External `servers` references are not followed. |

## Vulnerability assessment

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Security headers and cookies | Implemented | `run_security_headers`, core tests | Passive response analysis. |
| TLS configuration | Implemented | `run_tls_configuration`, core tests | Certificate validation and bounded TLS metadata; no destructive TLS testing. |
| Sensitive file exposure | Implemented | `run_exposed_files`, core tests | Small configured path list, GET only, with excluded-path handling. |
| HTTP method posture | Implemented | `run_http_method_posture` | OPTIONS analysis; PUT/DELETE/TRACE are not sent. |
| CORS policy | Implemented | `run_cors_policy` | Bounded GET requests with configured Origin values. |
| Nuclei | Opt-in | Docker adapter, reviewed template pack, tool inventory | Requires Docker, `VULNEX_ENABLE_NUCLEI=true`, and an explicit reviewed template directory. |
| OWASP ZAP | Opt-in/unavailable until image installed | Docker baseline adapter and capability matrix | Requires the ZAP image and isolated worker runtime; skipped stages are reported honestly. |

## Safe validation

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Reflected XSS | Lab-only implemented | `validation.py`, `tests/test_validation.py` | Harmless random marker over GET; only an explicitly attested lab authorization enables it. |
| SQL injection | Lab-only candidate | `validation.py`, validation tests | One inert quote GET probe detects database error signatures. It does not confirm exploitability, bypass authentication, alter data, or use time delays. |
| BOLA/BFLA | Candidate only | OpenAPI candidate logic in `checks.py` | `{id}` operations lacking declared auth are reported as candidates. Cross-user confirmation requires approved test identities and is not automated. |
| JWT weaknesses | Lab-only implemented | `validation.py`, JWT tests | Reads a lab-provided token and checks algorithm/expiry configuration; it does not forge tokens or brute-force secrets. |
| SSRF | Lab simulation only | `validation.py` | Detects the bundled training-lab simulation, never probes real internal services. |

## Processing, prioritization, and output

| PS-08 requirement | Status | Evidence |
|---|---|---|
| Deduplication and fingerprinting | Implemented | `findings.py` stable fingerprints and evidence aggregation |
| Evidence and redaction | Implemented | Evidence storage, request/response redaction, traffic log |
| Confidence and CWE/OWASP mapping | Implemented | Finding drafts and report serializers |
| Contextual risk prioritization | Implemented | `contextual_risk_details`; dashboard and Markdown report show factors/defaults |
| CVSS v3.1 estimate | Implemented | `cvss.py`, reference-vector tests |
| CVSS v4.0 | Implemented | FIRST MacroVector reference algorithm, explicit scoring endpoint, and reference-vector tests |
| JSON/SARIF/Markdown reports | Implemented | `/api/v2/jobs/{id}/report`, `/report/sarif`, `/report/markdown` |
| “What was not tested” transparency | Implemented | Coverage summary, skipped stages, `not_tested` report section |
| Extension observations | Implemented | `extension/`, authenticated observation endpoints | Passive, authorization-gated collection only; observations are not silently converted into findings. |

## Operations, identity, and frontend structure

| PS-08 requirement | Status | Evidence | Boundary |
|---|---|---|---|
| Administrator-managed users and roles | Implemented | `POST/GET /api/v2/auth/users`, `frontend/app/dashboard/account/page.tsx`, `backend/tests/test_auth_login.py` | Only authenticated administrators can create or list accounts; the list never returns password hashes. |
| User password changes | Implemented | `POST /api/v2/auth/change-password`, `security.hash_password`, `token_version`, `backend/tests/test_auth_login.py` | Requires the current password, stores a scrypt hash, records an audit event, and revokes existing sessions. |
| First administrator setup | Implemented | `POST /api/v2/auth/bootstrap`, login experience and bootstrap tests | Available only while the user table is empty; no default credentials or public sign-up. |
| Functional application navigation | Partial | `frontend/app/dashboard/navigation.tsx`; `/dashboard/attack-surface`, `/dashboard/traffic`, `/dashboard/findings`, `/history`, `/dashboard/account` | Attack surface, traffic, findings, history, and account security use dedicated routes. Assessment creation, job controls, scanner inventory, and authorization management still share Overview. |
| Complete PS-08 enterprise information architecture | Partial | Existing dashboard and dedicated routes listed above | Dedicated remediation, threat-intelligence, approval, and export-center routes are not implemented; the remaining Overview sections still need extraction. |

## Verification snapshot

The maintained backend suite currently passes **103 tests**, and the extension suite passes **3 tests**. The frontend lint, Vitest suite (**25 tests**), and Next.js production build pass. External dependencies remain environment-specific; use `/api/v2/tools` and `/api/v2/capabilities` on the target installation before claiming a scanner ran.

