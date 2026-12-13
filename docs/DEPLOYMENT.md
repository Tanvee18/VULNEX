# Deployment Guide

## Prerequisites

- Python 3.11+
- Node.js 20.9+ (Next.js 16 requirement)
- SQLite (the current database implementation)

## Backend Deployment

1. Reuse the existing Windows virtual environment and start the ASGI app from the backend directory:
   ```powershell
   Set-Location F:\VULNEX\backend
   & .\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8100
   ```

   `backend/main.py` defines `app`, initializes the configured SQLite database, and registers the API router. Use `main:app`, not `vulnex_core.router:app`. Check `http://127.0.0.1:8100/health` and `http://127.0.0.1:8100/docs`. Database and import errors are startup errors and should be fixed rather than bypassed.

2. Start the single local SQLite queue worker in a second PowerShell terminal:
   ```powershell
   Set-Location F:\VULNEX\backend
   & .\.venv\Scripts\python.exe worker.py
   ```

3. Configure environment variables:
   - `VULNEX_SECRET` - Must be at least 32 characters in production
   - `VULNEX_ENV` - Set to `production` for production mode
   - `VULNEX_DB` - SQLite database path (defaults to `backend\vulnex.db`)
   - `VULNEX_FRONTEND_ORIGINS` - Comma-separated exact frontend origins for CORS (defaults to localhost and 127.0.0.1 on port 3000)

## Frontend Deployment

1. Set the API origin and start the frontend in a third PowerShell terminal:
   ```powershell
   Set-Location F:\VULNEX\frontend
   $env:NEXT_PUBLIC_API_URL = "http://127.0.0.1:8100"
   npm.cmd run dev
   ```

2. For a production build:
   ```bash
   npm.cmd run build
   npm.cmd run start
   ```

Stop API, worker, and frontend with `Ctrl+C` in their respective terminals. The browser app's default API origin is already `http://127.0.0.1:8100`; CORS allows `http://localhost:3000` and `http://127.0.0.1:3000` by default, with credentials disabled. Set `NEXT_PUBLIC_API_URL` only when intentionally changing the API origin.

## Security Headers

Security headers are **implemented** in `frontend/next.config.js`:

- **Content-Security-Policy**: Restricts scripts, styles, images, fonts, connections, frames, and objects
- **X-Content-Type-Options**: `nosniff`
- **Referrer-Policy**: `strict-origin-when-cross-origin`
- **X-Frame-Options**: `DENY`
- **Permissions-Policy**: Disables accelerometer, camera, geolocation, gyroscope, magnetometer, microphone, payment, USB

These headers are automatically applied to all routes via Next.js `headers()` config.

## Kill Switch

The application includes a global kill switch (`KILL = threading.Event()` in `control.py`). When engaged, all egress through `ScopedExecutor` is refused. This is controlled via the `/api/v2/killswitch` endpoint (admin only).

## Recovering a locally locked administrator login

Login failures are counted by normalized username and by the client IP seen by the backend. After the configured lockout expires, the next failed attempt starts a fresh counter. A successful login clears the matching username and IP counters. `X-Forwarded-For` is not trusted unless a separately configured trusted-proxy policy is added.

For a legitimate administrator who remains locked out, run the recovery utility from `backend` on the machine hosting the database. Use the username and the client IP the backend sees (for a local browser this is commonly `127.0.0.1` or `::1`):

```powershell
cd F:\VULNEX\backend
.\.venv\Scripts\python.exe .\recover_login_lockout.py --username "admin" --ip "127.0.0.1"
```

The utility requires typing a confirmation phrase. It verifies the account is a unique administrator, clears only that username's bucket and the explicitly supplied IP bucket, and appends a hash-chained audit event. It does not change passwords, user records, or assessment data. If the IP is unclear, inspect the server-side request's `request.client.host`; do not guess or trust a forwarded header. The tool uses the configured database; set `VULNEX_DB` before running it when the deployment uses a non-default database.

## Resetting an administrator password

If the password is unknown, run the local reset utility from `backend` on the machine hosting the database:

```powershell
cd F:\VULNEX\backend
.\.venv\Scripts\python.exe .\scripts\reset_admin_password.py
```

It lists the administrator accounts found in the selected database and prompts for the account name and a new password. It does not create accounts or use a default username/password. It increments the account's token version, clears that administrator's username throttle bucket, and writes a hash-chained audit event. It does not clear a shared client-IP lockout; use the lockout recovery utility above if login still returns HTTP 429. Ensure `VULNEX_DB` points to the same database used by the running backend.

## Production Checklist

- [ ] VULNEX_SECRET is >= 32 characters
- [ ] VULNEX_ENV=production is set
- [ ] Database is properly initialized
- [ ] SSL/TLS is configured for HTTPS
- [ ] CSP headers are configured (already in next.config.js)
- [ ] Regular backups of the SQLite database

## Environment Variables Reference

| Variable | Required | Description |
|---|---|---|
| VULNEX_SECRET | Yes (prod) | JWT signing secret, >= 32 chars in production |
| VULNEX_ENV | No | `production` or `development` (default: development) |
| VULNEX_DB | No | SQLite path (default: `backend\vulnex.db`) |
| VULNEX_FRONTEND_ORIGINS | No | Comma-separated CORS origins (defaults to localhost and 127.0.0.1 on port 3000) |
| CRAWL_MAX_PAGES | No | Max pages for web crawl (default: 20) |
| MAX_RPS | No | Max requests per second for egress (default: 10) |
| TOKEN_TTL_MINUTES | No | JWT token TTL in minutes (default: 30) |

## Optional local analyst model

Deterministic `local_rules` analysis remains the default. To enable Ollama, set `VULNEX_ENABLE_OLLAMA=true`, install and run Ollama on the same machine, then set `VULNEX_OLLAMA_MODEL` (default `llama3.1:8b`). `VULNEX_OLLAMA_ENDPOINT` defaults to `http://127.0.0.1:11434`; non-loopback endpoints are rejected so finding evidence is not sent to a remote service. `VULNEX_OLLAMA_TIMEOUT` defaults to 20 seconds and is capped at 60 seconds. If Ollama is unavailable or returns invalid output, analysis falls back to `local_rules`. The model explains existing findings only; it cannot execute tools or create findings.
