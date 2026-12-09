# vulnex_core - integration guide (additive; nothing existing is replaced)

## 1. Copy
Copy the `vulnex_core/` folder and `tests/test_core.py` into `C:\Users\palla\Desktop\VULNEX\backend\`.
Commit your current project first (`git add -A; git commit -m "pre vulnex_core"`).

## 2. Install (PowerShell, backend venv)
```powershell
& "C:\Users\palla\Desktop\VULNEX\backend\.venv\Scripts\python.exe" -m pip install -r requirements-core.txt
```
Tested on Python 3.12 (Linux). Not yet run on 3.14/Windows - if `pip` fails on 3.14, tell me which package.

## 3. Mount in `backend/main.py` (3 lines, no existing code removed)
```python
from vulnex_core import router as core_router, init_core
init_core()                    # creates backend/vulnex.db
app.include_router(core_router)  # new routes live under /api/v2
```
CORS: make sure your existing CORSMiddleware has `allow_headers=["*"]` (or includes "Authorization") and
`allow_methods=["*"]`, otherwise the browser will block login/job calls from http://localhost:3000.

## 4. No legacy scope endpoint to protect
The old `POST /api/scope/register` endpoint does not exist in vulnex_core. The new authorization flow uses:
- `POST /api/v2/authorizations` - create authorization (requires operator role)
- `POST /api/v2/authorizations/{id}/verify` - prove ownership via DNS TXT or well-known
- `POST /api/v2/authorizations/{id}/revoke` - revoke authorization

The old `POST /api/discovery/run` can stay as the "Simulated" demo path until the dashboard moves to /api/v2.

## 5. Run
```powershell
& "...\.venv\Scripts\python.exe" -m uvicorn main:app --app-dir "C:\Users\palla\Desktop\VULNEX\backend" --reload --host 127.0.0.1 --port 8000
```
Swagger: http://127.0.0.1:8000/docs -> section `vulnex-core`.

## 6. Smoke test in Swagger (or run `python -m pytest -q` in backend/)
1. `POST /api/v2/auth/bootstrap`  {"username":"admin","password":"<10+ chars>"}  (works once)
2. `POST /api/v2/auth/login` -> copy `access_token` -> Authorize button (Bearer)
3. Start a local lab target, e.g. `docker run -p 3000:3000 bkimminich/juice-shop`
4. `POST /api/v2/authorizations` {"domain":"127.0.0.1","lab_mode":true,"scope":{"ports":[3000]},"rate_limit_rps":5}
5. `POST /api/v2/jobs` {"authorization_id":1,"target_url":"http://127.0.0.1:3000/"}  -> read the `plan` (scan-plan preview)
6. `POST /api/v2/jobs/1/approve` then `POST /api/v2/jobs/1/start`; poll `GET /api/v2/jobs/1`
7. `GET /api/v2/jobs/1/findings`, `GET /api/v2/evidence/{id}`, `GET /api/v2/stats`
8. `GET /api/v2/audit/verify` (hash chain) and `POST /api/v2/guardrails/selftest` (Scope Red-Team score)

## 7. What each module does
| File | Role |
|---|---|
| db.py / audit.py | SQLite schema; hash-chained tamper-evident audit log |
| security.py / auth.py | scrypt passwords, HS256 JWT (alg pinned), roles admin/user/collector/guest/demo |
| authorization.py | scope model, ownership proof (DNS TXT / well-known file), expiry, allowed test classes, lab attestation |
| netguard.py | IP classification, DNS-pinned connections, SSRF-safe verification fetch |
| scoped_executor.py | ScopeGate + ScopedExecutor: the only egress path (scope, redirects, rate limit, budget, kill switch) |
| checks.py / findings.py | detection-only checks, proof-carrying evidence (SHA-256), secret redaction |
| jobs.py | state machine, scan-plan preview, approvals (2 for intrusive), runner, coverage map |
| redteam.py | guardrail self-test (no network traffic) |
| router.py | /api/v2 endpoints |

## 8. Known limits (be upfront in the demo)
- Only 2 built-in checks (security headers, exposed .git/.env). Nuclei/ZAP/BOLA/JWT adapters are NOT built yet.
- No AI layer, reports, signed receipts, KEV/EPSS, attack-path graph yet.
- Login throttling and kill switch are in-process memory (reset on restart; fine for one uvicorn worker).
- Lab attestation lets an admin assert ownership of loopback/private targets - intended for your own lab only.
- Ownership verification for real domains needs a public DNS record/web file; untested against live DNS here.
