# RUNBOOK - how to execute TASK.md (protocol, not spec)

TASK.md is the spec (phases, requirements). This file is HOW you work. If they conflict on safety or honesty, this file and the safety rules win. If anything is ambiguous, STOP and ask; never guess.

## 0. Hard rules
1. No /loop, no autonomous continuation, no auto-advancing to the next phase. After each phase: report, then STOP until I write `APPROVED PHASE N`.
2. Local git only: commits/diffs/status are fine. NO push, remotes, PRs, `gh`, or network git commands. Starting commit: 7f82a5b. Work on branch feature/vulnex-expansion.
3. Safety invariants (never weaken): ScopeGate, ScopedExecutor as the only egress, authorization/approval flow, audit chain, redaction, detection-only (GET/HEAD/OPTIONS). Lab app: loopback only. Never scan anything except the local lab. Static tools get no network.
4. Additive-only: new files/modules; minimal registrations in existing files. Never rename/move/delete/reformat existing code. Preserve line endings and encodings. DB changes additive only (test on a COPY of vulnex.db).
5. Never edit an existing test to make it pass. If an existing test must change, show the diff and justify why behaviour is preserved. Fix root causes, not tests.
6. No hardcoded findings, scores, counts, tool outputs or benchmark numbers in production code. Missing tool/model/data => status `unavailable` with reason, never canned output. Fixtures only in lab/ and tests/fixtures/, labelled.
7. Windows/PowerShell. Check Python 3.14 compatibility before adding any dependency; if unsure, say so.
8. Do not install heavy tools into the main environment; isolate (venv/Docker/WSL).

## 1. Evidence system (this is what stops bluffing)
Create ONCE at the start (Phase 0 of this run) and then never weaken:
- `scripts/verify.ps1 -Phase N`: runs and saves REAL output to `docs/evidence/phase-N/verify-<timestamp>.txt`:
  `git status --short`; `git diff --stat -w --ignore-space-at-eol 7f82a5b`; backend `pytest -q -rs` (shows skip reasons); frontend lint, build, and JS tests; OpenAPI export + diff vs `docs/openapi_before.json` (must only ADD); `scripts/scan_hardcoded.ps1`.
- `scripts/scan_hardcoded.ps1`: greps NON-test code for suspicious literals (mock, fake, demo, simulated, hardcoded, TODO, FIXME, sample_findings, canned) and prints every hit for review.
- `docs/PROGRESS.md`: one row per requirement with status in {VERIFIED, IMPLEMENTED-UNVERIFIED, NOT DONE, BLOCKED, NEEDS-HUMAN-CHECK} and a pointer to an evidence file. The word "done" is not allowed. VERIFIED requires an evidence file produced by a script or a pasted command output that I can re-run.
- Evidence files are never edited by hand.
- Anything needing a browser/GUI (CSP violations, extension loading, UI behaviour) is NEEDS-HUMAN-CHECK with exact steps for me. Never claim it works.

## 2. Work-item loop (every requirement, in order)
1. Read the existing code first (show the relevant lines). State the acceptance criteria in one or two lines.
2. Write a FAILING test (or reproduction). Run it; paste the failure. If it cannot fail because the behaviour already exists, say so and show proof.
3. Make the smallest change. One concern per commit.
4. Run the test; paste the pass. Then run the full regression (`scripts/verify.ps1`); the pass count must never drop below baseline.
5. Update PROGRESS.md from evidence only.
6. If a fix fails twice, STOP and report what you tried. Do not pile on workarounds.

## 3. Phase gate (before reporting)
Run an adversarial self-review: list 5 ways your claims could be false and check each with a command (e.g. does the test import the real module, or a copy? does the endpoint really return 401 over HTTP? did any existing test change? is any behaviour hardcoded? is the diff larger than intended?). Then produce the report:
- Requirements table: requirement | status | evidence file/line
- `git status --short` and `git diff --stat -w` (every modified existing file justified in one line)
- Exact test counts: passed/failed/skipped, before and after
- OpenAPI diff summary (additions only)
- NEEDS-HUMAN-CHECK list with steps
- Known gaps and anything unverified
Then STOP.

## 4. Order of work
- Resume: read docs/PROGRESS.md. If it does not exist, create the evidence system (section 1), capture the baseline from commit 7f82a5b in a clean worktree, and record all Phase 1 items 1-18 with their CURRENT truthful status. Report and stop (this is the "Phase 0" of this run).
- PHASE 1 remaining work. Corrections to apply first:
  a. Show `git status --short` and the whitespace-insensitive diff for frontend/app/dashboard/page.tsx; remove unintended churn.
  b. Revert Scope.runtime_authorization_verified (clients could set it). Label the real flag from api-spec-discovery output in the UI as "declared, not verified".
  c. Reconcile OpenAPI path counts (34 vs 42+1); regenerate baseline from 7f82a5b.
  d. CSV: tests must import the real frontend/app/lib/csv module; fix the falsy bug (0 must stay "0"); exact test count.
  e. Fix backend/INTEGRATION.md (the /api/scope/register section is false for the current code).
  f. KNOWN_LIMITATIONS: note script-src 'unsafe-inline' limits XSS protection; propose a nonce-based CSP. Do not change the CSP yet.
  g. Then items 2, 3, 8, 7, 10, 11 (restart-persistence tests: lockout, kill switch; logout invalidates old token; password policy not applied at login; every crawl fetch goes through ScopedExecutor; mixed public/private DNS answers blocked), then 5 and 6 (redaction of query params/JSON keys/high-entropy tokens; configurable CORS probe origins).
- PHASES 2-8 exactly as in TASK.md, in order, one per approval: lab + ground truth + benchmark; CVSS 3.1 (verified against FIRST examples, no hand-rolled v4); checks to the real number (generated CHECKS.md, tests on vulnerable and hardened variants); static tools (offline, path-confined, secrets never stored); four features (signed receipts, fix verification + diff, root-cause clustering, injection-hardened AI analyst); browser extension (passive, server-verified); extras (max 2).
- Phase-specific rule: measured numbers (precision/recall, request counts, scores) must come from running scripts against the lab. If a number appears in a report, the command that produced it must be in the evidence file.

## 5. Context hygiene
If the conversation gets long or you notice you are summarising instead of checking, write docs/PROGRESS.md, say so, and tell me to start a fresh session. Do not push on with degraded context.

## 6. Final deliverable (after Phase 8 approval)
Final PROGRESS.md table, the generated CHECKS.md, benchmark output, and an honest known-gaps list. Nothing is called complete without evidence.