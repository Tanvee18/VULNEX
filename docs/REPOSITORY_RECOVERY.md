# Repository recovery and branch reconciliation

## Recovery point

- Selected working branch: `codex/fix-assessment-results`.
- Recovery commit: `ef14550` (`Fix assessment result navigation and runbook`).
- At inspection, the branch matched `origin/codex/fix-assessment-results`; there were no tracked working-tree edits. Changes not in that commit remain as untracked files and are preserved below.
- `main` is four commits ahead of `origin/main`; both `main` and the selected branch descend from `7f31785` (`Complete VULNEX PS-08 platform enhancements`). No branch switch, merge, reset, commit, or push was performed during this recovery pass.

## Branch choice

Keep `codex/fix-assessment-results` as the working branch. It is the branch the user pushed for the current assessment-result and runbook work, is already published on `origin`, and contains the stronger security implementation for authentication, extension credentials, evidence handling, and result navigation. The `main` branch contains a few useful independent lab-container fixes, but also has conflicting changes that remove security controls. It is not safe to merge `main` wholesale.

## File-level reconciliation

| Files or paths | Decision | Reason |
|---|---|---|
| `backend/vulnex_core/auth.py`, `db.py`, `router.py`, `security.py` | Keep selected-branch versions | They retain normalized usernames, canonical client IPs, persistent throttling with `Retry-After`, equal invalid-login responses, extension-only tokens, password-change/session-revocation routes, and additive database migration. `main` removes several of these behaviors and the normalized username migration. |
| `backend/vulnex_core/analyst.py`, `config.py` | Keep selected-branch versions | The selected version retains the optional, disabled-by-default loopback Ollama provider with bounded/redacted evidence and deterministic fallback. `main` removes the provider and supporting result fields. |
| `backend/vulnex_core/control.py` | Keep selected-branch version | It already fails closed on database errors and observes persisted kill-switch changes. Verify its cross-process behavior with tests before changing it. |
| `extension/background.js`, `manifest.json`, `popup.js`, `content.js` | Keep selected-branch implementation | It validates a loopback backend, token expiry, extension message sender and page origin, and queues only authorized passive observations. `main` removes those checks and broadens host permissions. |
| `backend/main.py` | Keep selected-branch CORS defaults | They are limited to the local dashboard on ports 3000; `main` adds port 3002 without a project requirement. |
| `frontend/app/dashboard/**`, `frontend/app/history/page.tsx`, `frontend/app/lib/**` | Keep selected-branch UI and result work | The selected branch retains the account, attack-surface, findings, traffic, and result views; the history card now links to findings for the selected assessment. `main` deletes the findings route and removes some of the current account/session UX. |
| `README.md` | Keep selected-branch startup and worker guidance; continue refining against runtime checks | `main`'s setup recreates the virtual environment and installs dependencies on every first-run path, changes the documented password minimum, and omits the essential explanation that queued jobs need the separate worker. |
| `scripts/start_vulnex.ps1`, `scripts/stop_vulnex.ps1` (only on `main`) | Do not copy as written | The starter binds the API to `0.0.0.0`, and the stopper trusts a PID file and force-stops arbitrary PIDs without checking executable, command line, or start time. These conflict with loopback-only and safe-stop requirements. A safe runner must be built and verified before adoption. |
| `lab/VULNEX_Vulnerable_Web_Lab/app.py`, Dockerfile, compose file | Selectively adapt the container bind/secret fixes from `main` | Container networking needs an explicit opt-in bind inside the container while publishing only to host loopback. Keep local execution loopback-only. Generate the demo session secret at runtime instead of using a constant. |
| `lab/vulnerable_site/app.py`, Dockerfile | Keep local loopback policy; fix the Docker invocation explicitly | The current Dockerfile requests `0.0.0.0`, while the Python app rejects non-loopback binds. The `main` Dockerfile also passes an unexpanded `$VULNEX_LAB_PORT` in JSON `CMD`; the change must make container-mode port handling work without widening host exposure. |
| `docs/IMPLEMENTATION_AND_VERIFICATION_REPORT.md` (only on `main`) | Do not copy its completion claims | It claims production readiness and full phase completion despite documenting unavailable Docker and partial scans. Keep the PS-08 matrix and limitation language evidence-based. |
| `LICENSE`, `backend/package-lock.json` (only on `main`) | Preserve for review; do not port automatically | The license is a legal choice that needs confirmation; the backend lockfile is not used by the Python backend. |
| `backend/tests/test_phase1_regressions.py` (only on `main`) | Review selected regression tests for compatibility and safety | Cross-process kill-switch and lab-bind tests may be useful; Docker-start tests must be run only when Docker is available and against the loopback-only lab. |

## Untracked files preserved

Meaningful pending project files are preserved: phase reports, auth recovery/password-reset/analyst tests, the extension content script, frontend account and analysis routes/components, frontend API/auth helpers and tests, and the extension regression test. `frontend/AGENTS.md` is a Next.js-generated contributor guide and is preserved. `test.txt`, `tasklist_output.txt`, and the oddly named `Ctemptasklist.txt` / `FVULNEXtasklist.txt` appear to be diagnostics or scratch files; they were inspected and left untouched rather than deleted. No untracked file was discarded.

## Verification state

The selected branch was reverified on 2026-12-14: backend tests 109 passed (two dependency deprecation warnings), extension tests 3 passed (same warnings), frontend lint clean, Vitest 25 passed, and production build passed. In a temporary isolated database the browser bootstrap, login, dashboard API connection, logout, and subsequent login were observed. The full PS-08 platform remains partial; no live browser-started assessment or screenshot file was produced. No user database was opened.
