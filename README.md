# VULNEX

VULNEX is a local, authorization-first assessment workspace. It stores users, authorizations, jobs, stage results, discovered asset candidates, findings, and evidence in SQLite.

The requirement-by-requirement PS-08 implementation and limitation matrix is in [`docs/PS08_COMPLIANCE_MATRIX.md`](docs/PS08_COMPLIANCE_MATRIX.md).

## What the current pipeline does

After authorization proof and job approval, the API queues a job. A separate local worker runs these stages:

1. **Passive discovery:** Installed Subfinder and Amass adapters collect candidate subdomains. Results from both are merged and deduplicated, labeled by whether they match declared scope, and never automatically scanned.
2. **Network inventory:** If Nmap is installed, VULNEX runs TCP connect plus light service/version detection (`-sT -sV --version-light`) against only scope-gate-validated IP addresses and authorized TCP ports. It does not run OS fingerprinting or NSE scripts. Service probes are network traffic and are used only within the declared authorized ports. If Nmap is unavailable or cannot run, the built-in Surface Scout performs basic scoped TCP connect probes.
3. **API schema discovery:** VULNEX makes scoped GET requests to configured common OpenAPI/Swagger paths. It inventories bounded operation metadata, documented security declarations, and sensitive-looking request field names. It does not import references, crawl external `servers` URLs, or validate runtime authorization.
4. **HTTP and TLS checks:** The built-in checks review security headers, cookie flags, common exposed files (`/.git/HEAD`, `/.env`), and HTTPS certificate validation. TLS handshakes use scope validation, a DNS-pinned IP, SNI, and a standard certificate-validating context. HTTP targets mark TLS as not applicable.
5. **Optional scanner integrations:** Nuclei can run through the reviewed-template Docker adapter when `VULNEX_ENABLE_NUCLEI=true` and a reviewed template directory is configured. ZAP has the same isolated Docker adapter, but remains unavailable unless its image is installed. If either prerequisite is missing, the job records an explicit skipped stage and the report lists it under `not_tested`; VULNEX never silently claims that the scanner ran.
6. **Same-origin endpoint crawl:** A bounded GET-only crawler follows same-origin links up to `VULNEX_CRAWL_MAX_PAGES` (default 20, maximum 100). It does not submit forms, follow links to other origins, or visit common logout/delete/reset paths. OPTIONS-only method posture records the declared `Allow` header; it never sends PUT, DELETE, TRACE, or other state-changing methods.
7. **Traffic workbench:** Every HTTP response hop is stored in a per-assessment traffic log with redacted sensitive query/header/body values. The dashboard provides a site map, endpoint and parameter inventory, passive technology hints, filters, request/response metadata, response excerpts, curl export, response diff, and HAR 1.2 export (up to 5,000 records).
8. **Safe Repeater, job controls, and drift:** Repeater can send one GET, HEAD, or OPTIONS request per click through the original job's active authorization, scope gate, and rate limit; redirects are not followed. Running assessments can be paused at the next scoped HTTP request or canceled. Assessment history compares findings and endpoints with the prior completed job under the same authorization. Missing findings are labeled "not observed now," not automatically "fixed." The dashboard exposes checks that were not tested or completed.

Findings keep multiple evidence references when identical reports are deduplicated. Evidence redacts credentials, Set-Cookie values, and sensitive query parameters. Findings include an explainable prototype priority score with visible defaults; it is separate from CVSS. Assessment responses and JSON reports include check coverage, skipped checks, stages, and assets. Coverage excludes checks marked not applicable and reports skipped or failed work as incomplete.

Each finding also includes a deterministic, offline analyst explanation (`analysis.source=local_rules`) covering impact, confidence, remediation, and prioritization. No remote AI service is contacted unless a future provider integration is explicitly configured.

The dashboard's **Scanner status** is an availability/integration inventory, not proof that a tool ran for a particular assessment. Execution proof is the assessment's pipeline stages, traffic log, assets, and evidence. A tool or stage shown as unavailable or gated is reported as not tested and is excluded from completed coverage.

The current version does **not** implement destructive or authenticated SQL injection confirmation, cross-user BOLA confirmation, broad API fuzzing, AI-generated advice, interactive attack-path analysis, SBOM scanning, or verified remediation workflow. Safe lab-only validation is available for reflected XSS, a single inert SQLi error-signal candidate probe, unauthenticated disclosure, JWT configuration, and the lab SSRF simulation; the SQLi result is explicitly a candidate and never exploit proof. OpenAPI object-ID operations are reported as BOLA candidates without attempting cross-user access. Certificate Transparency is queried as a passive, scope-filtered candidate source for public domains; private/IP lab targets are intentionally excluded. CVSS v3.1 and CVSS v4.0 vector evaluators are available; scores are only emitted for explicitly assigned vectors, while the explainable custom priority score remains separate. The current build does not claim a comprehensive VAPT result. No built-in check uses state-changing HTTP methods or exploit payloads. Reports can be downloaded as JSON, SARIF, or Markdown; the dashboard can be printed to PDF. The `/api/v2/capabilities` endpoint exposes these runtime limits to the UI and integrations.

## Windows local setup

Use three PowerShell terminals. From the repository root, start the backend API:

```powershell
cd backend
py -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8100
```

Start the queue worker in a second terminal. It runs approved jobs from the local SQLite queue:

```powershell
cd backend
& .\.venv\Scripts\python.exe worker.py
```

Start the Next.js dashboard in a third terminal:

```powershell
cd frontend
npm.cmd ci
$env:NEXT_PUBLIC_API_URL = "http://127.0.0.1:8100"
npm.cmd run dev
```

Open http://localhost:3000/dashboard. Create the first administrator account in the sign-in screen with a password of at least 10 characters. For public domains, publish the DNS TXT ownership proof shown in the dashboard before starting the assessment. For local lab targets, an administrator can enable lab attestation; the backend limits this to local/private targets. The dashboard shows active assessments and extension delivery health; completed, failed, and cancelled jobs are available at `/history`.

External tools can be placed in `.tools\bin` under the repository root; VULNEX discovers them there without a global PATH change. Alternatively, add them to `PATH` or configure `VULNEX_SUBFINDER_BIN`, `VULNEX_AMASS_BIN`, `VULNEX_NMAP_BIN`, `VULNEX_ZAP_BIN`, and `VULNEX_NUCLEI_BIN`. Set `VULNEX_TOOLS_DIR` to use a different private tools directory. Scanner presence and adapter status appear in the dashboard. Subfinder and Amass run in passive discovery mode and return candidates only. Nmap receives only literal IP addresses produced by the scope gate and the authorization's explicit port list.

Run `& .\scripts\check_environment.ps1` from the repository root for a read-only dependency preflight. It distinguishes an installed Docker CLI from a running Docker daemon and does not install software or contact assessment targets.


Useful optional configuration variables include `VULNEX_API_SPEC_PATHS`, `VULNEX_API_REPLAY_MAX_OPERATIONS`, `VULNEX_SUBFINDER_TIMEOUT`, `VULNEX_AMASS_TIMEOUT`, `VULNEX_CT_LOG_ENDPOINT`, `VULNEX_CT_TIMEOUT`, `VULNEX_CT_MAX_BYTES`, `VULNEX_CT_POLL_S`, `VULNEX_NMAP_TIMEOUT`, `VULNEX_NMAP_HOST_TIMEOUT`, `VULNEX_MAX_DISCOVERED_ASSETS`, `VULNEX_CRAWL_MAX_PAGES`, and `VULNEX_WORKER_POLL`. `VULNEX_CT_POLL_S` is disabled at `0` by default; when enabled, the worker polls only verified, unexpired public authorizations and stores candidates in the CT inventory (`GET /api/v2/ct/discoveries`). Tool runtime configuration is stored under `.tools\runtime` so scanners do not write into unrelated user-profile locations. Keep the API and worker bound to localhost while developing. Do not expose this local development setup to the internet.

## API

FastAPI docs: http://127.0.0.1:8100/docs. Authenticated routes are under `/api/v2`. The frontend API origin can be changed with `NEXT_PUBLIC_API_URL`. Optional Nuclei execution requires `VULNEX_ENABLE_NUCLEI=true` and `VULNEX_NUCLEI_TEMPLATE_DIR=D:\VULNEX_FINAL\.tools\nuclei-templates-reviewed`; it remains disabled by default.

The SQLite queue supports a single local worker. The database path is portable: it defaults to `backend\vulnex.db` under the checked-out repository and can be overridden with `VULNEX_DB`. A multi-user deployment should move job coordination and records to PostgreSQL and use a durable queue such as Redis with Celery/RQ, while running each scanner in an isolated worker with network egress restricted to approved addresses and ports.
