# VULNEX

VULNEX is a local, authorization-first assessment workspace. It stores users, authorizations, jobs, stage results, discovered asset candidates, findings, and evidence in SQLite.

## What the current pipeline does

After authorization proof and job approval, the API queues a job. A separate local worker runs these stages:

1. **Passive discovery:** Installed Subfinder and Amass adapters collect candidate subdomains. Results from both are merged and deduplicated, labeled by whether they match declared scope, and never automatically scanned.
2. **Network inventory:** If Nmap is installed, VULNEX runs TCP connect plus light service/version detection (`-sT -sV --version-light`) against only scope-gate-validated IP addresses and authorized TCP ports. It does not run OS fingerprinting or NSE scripts. Service probes are network traffic and are used only within the declared authorized ports. If Nmap is unavailable or cannot run, the built-in Surface Scout performs basic scoped TCP connect probes.
3. **API schema discovery:** VULNEX makes scoped GET requests to configured common OpenAPI/Swagger paths. It inventories bounded operation metadata, documented security declarations, and sensitive-looking request field names. It does not import references, crawl external `servers` URLs, or validate runtime authorization.
4. **HTTP and TLS checks:** The built-in checks review security headers, cookie flags, common exposed files (`/.git/HEAD`, `/.env`), and HTTPS certificate validation. TLS handshakes use scope validation, a DNS-pinned IP, SNI, and a standard certificate-validating context. HTTP targets mark TLS as not applicable.
5. **Gated integrations:** ZAP and Nuclei presence is detected, but their stages remain skipped until a hardened scanner worker enforces target IP/port egress and reviewed configurations. Their unrestricted command-line modes are not launched by the assessment worker.
6. **Same-origin endpoint crawl:** A bounded GET-only crawler follows same-origin links up to `VULNEX_CRAWL_MAX_PAGES` (default 20, maximum 100). It does not submit forms, follow links to other origins, or visit common logout/delete/reset paths. OPTIONS-only method posture records the declared `Allow` header; it never sends PUT, DELETE, TRACE, or other state-changing methods.
7. **Traffic workbench:** Every HTTP response hop is stored in a per-assessment traffic log with redacted sensitive query/header/body values. The dashboard provides a site map, endpoint and parameter inventory, passive technology hints, filters, request/response metadata, response excerpts, curl export, response diff, and HAR 1.2 export (up to 5,000 records).
8. **Safe Repeater, job controls, and drift:** Repeater can send one GET, HEAD, or OPTIONS request per click through the original job's active authorization, scope gate, and rate limit; redirects are not followed. Running assessments can be paused at the next scoped HTTP request or canceled. Assessment history compares findings and endpoints with the prior completed job under the same authorization. Missing findings are labeled "not observed now," not automatically "fixed." The dashboard exposes checks that were not tested or completed.

Findings keep multiple evidence references when identical reports are deduplicated. Evidence redacts credentials, Set-Cookie values, and sensitive query parameters. Findings include an explainable prototype priority score with visible defaults; it is separate from CVSS. Assessment responses and JSON reports include check coverage, skipped checks, stages, and assets. Coverage excludes checks marked not applicable and reports skipped or failed work as incomplete.

The current version does **not** implement SQL injection, XSS, BOLA, JWT exploitation/validation, broad API fuzzing, AI-generated advice, interactive attack-path analysis, SBOM scanning, or verified remediation workflow. ZAP and Nuclei remain detected-but-gated integrations. Certificate Transparency is not queried independently; passive candidates currently come from the installed Subfinder/Amass sources. The current build does not claim a comprehensive VAPT result. No built-in check uses state-changing HTTP methods or exploit payloads. Reports can be downloaded as JSON or CSV; the dashboard can be printed to PDF. The custom priority score is a triage aid, not a validated risk model or CVSS score.

## Windows local setup

Use three PowerShell terminals. From the repository root, start the backend API:

```powershell
cd backend
py -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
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
$env:NEXT_PUBLIC_API_URL = "http://127.0.0.1:8000"
npm.cmd run dev
```

Open http://localhost:3000/dashboard. Create the first administrator account in the sign-in screen with a password of at least 10 characters. For public domains, publish the DNS TXT ownership proof shown in the dashboard before starting the assessment. For local lab targets, an administrator can enable lab attestation; the backend limits this to local/private targets.

External tools can be placed in `.tools\bin` under the repository root; VULNEX discovers them there without a global PATH change. Alternatively, add them to `PATH` or configure `VULNEX_SUBFINDER_BIN`, `VULNEX_AMASS_BIN`, `VULNEX_NMAP_BIN`, `VULNEX_ZAP_BIN`, and `VULNEX_NUCLEI_BIN`. Set `VULNEX_TOOLS_DIR` to use a different private tools directory. Scanner presence and adapter status appear in the dashboard. Subfinder and Amass run in passive discovery mode and return candidates only. Nmap receives only literal IP addresses produced by the scope gate and the authorization's explicit port list.


Useful optional configuration variables include `VULNEX_API_SPEC_PATHS`, `VULNEX_API_REPLAY_MAX_OPERATIONS`, `VULNEX_SUBFINDER_TIMEOUT`, `VULNEX_AMASS_TIMEOUT`, `VULNEX_NMAP_TIMEOUT`, `VULNEX_NMAP_HOST_TIMEOUT`, `VULNEX_MAX_DISCOVERED_ASSETS`, `VULNEX_CRAWL_MAX_PAGES`, and `VULNEX_WORKER_POLL`. Tool runtime configuration is stored under `.tools\runtime` so scanners do not write into unrelated user-profile locations. Keep the API and worker bound to localhost while developing. Do not expose this local development setup to the internet.

## API

FastAPI docs: http://127.0.0.1:8000/docs. Authenticated routes are under `/api/v2`. The frontend API origin can be changed with `NEXT_PUBLIC_API_URL`.

The SQLite queue supports a single local worker. A multi-user deployment should move job coordination and records to PostgreSQL and use a durable queue such as Redis with Celery/RQ, while running each scanner in an isolated worker with network egress restricted to approved addresses and ports.
