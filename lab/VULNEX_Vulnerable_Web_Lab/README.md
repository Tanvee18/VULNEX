# VULNEX Vulnerable Web Lab

A deliberately vulnerable, **local-only** Flask application for testing VULNEX detection checks.

## Safety boundary
- Fake records and demo credentials only.
- Native Python runs bind to `127.0.0.1:5005` only. Container mode binds inside Docker so published traffic can reach it; Docker Compose publishes it only on host `127.0.0.1:5005`.
- No real external SSRF requests are made; `/api/preview` is a simulation.
- Do not deploy this app, expose it on a LAN, or use it against systems you do not own.
- Run it on a disposable lab machine or isolated VM if possible.

## Windows setup (without Docker)
From this folder in PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5005`.

The SQLite database `lab.db` is recreated with synthetic seed data each time `app.py` starts. Do not put real data in it.

## Docker (optional)
Docker Desktop must be healthy first. From this folder:

```powershell
docker build -t vulnex-vulnerable-lab .
docker run --rm -p 127.0.0.1:5005:5005 vulnex-vulnerable-lab
```

The container uses an ephemeral session-signing key unless `VULNEX_LAB_SECRET_KEY` is explicitly supplied. The Compose port mapping keeps the vulnerable target on host loopback. If Docker is unavailable, use the native Python steps above.

## Demo accounts
- `alice / alice123`
- `bob / bob123`
- `admin / admin123`

## Intentional test cases
| Path | Training weakness | Safe validation idea |
|---|---|---|
| `/login` | SQL injection | Send a quote in a username and observe the SQL error behavior |
| `/api/users` | Unauthenticated data exposure | Request the endpoint without logging in |
| `/notes?id=1` | IDOR / missing object-level authorization | Log in as Alice and compare note 1 and note 2 |
| `/search?q=...` | Reflected XSS | Submit a harmless HTML marker in the search field |
| `/guestbook` | Stored XSS | Submit a harmless HTML marker and reload |
| `/download?file=...` | Path traversal | Test path normalization only against files in this lab |
| `/admin` | Missing role authorization | Visit without an admin session |
| `/api/preview?url=...` | SSRF-like logic simulation | Observe simulated response; it never makes network requests |
| `/export?value=...` | CSV formula injection | Inspect downloaded CSV as text; do not open untrusted payloads in spreadsheet software |

## Reset
Stop the app and delete `lab.db`; it will be recreated on next start. This affects only this lab's synthetic database.
