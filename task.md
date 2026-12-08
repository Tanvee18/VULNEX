# TASK: VULNEX - fix limitations + add features (work on the REAL repo)

## 0. Ground rules (enforce throughout)

### Honesty: no bluffing, no hardcoding
- Never hardcode findings, scores, counts, tool output, benchmark numbers or "success" messages. Every number in the API/UI must be computed at runtime from DB records or real tool output.
- If a tool, binary, model or data file is missing, the feature must return `unavailable` with the reason. Never fall back to canned output. Fixtures are allowed ONLY under `lab/` and `tests/fixtures/`, clearly labelled.
- Do not claim anything works unless you ran it. Show the command and its real output. If a test fails or you could not run something, say so plainly.
- Do not pad counts. If I ask for ~30 checks, register only genuinely distinct checks and report the actual number.
- Label estimates as estimates (e.g. CVSS from a VULNEX rule mapping vs CVSS from an advisory).

### Do not disturb existing modules
- New branch `feature/vulnex-expansion`; one commit per phase.
- BEFORE changing anything: run the full backend tests and the frontend lint/build; save results to `docs/baseline.txt`. Export the OpenAPI JSON to `docs/openapi_before.json`.
- After every phase: re-run everything. All tests that passed at baseline must still pass. Write `scripts/openapi_diff.py` and show that the diff only ADDS paths/fields.
- Additive only: new files/modules. Touch existing files only for minimal registration (router include, check-registry entry, nav link). No renames, moves, deletions or reformatting of existing code.
- DB changes: additive migrations only (CREATE TABLE IF NOT EXISTS, ADD COLUMN with default). Test the migration on a COPY of the existing vulnex.db.
- Risky features sit behind config flags, default OFF. With flags off, behaviour must be identical to today.
- Never weaken: ScopeGate, ScopedExecutor as the single egress, authorization/approval flow, audit chain, redaction, detection-only (GET/HEAD/OPTIONS). If a requirement conflicts with these, STOP and ask me.
- Heavy tools (semgrep etc.) go in isolated envs/containers, not the main requirements. Check wheel/compat for Python 3.14 on Windows; if something fails, say so and propose an alternative.

### Process
- Phase 0: inspect and report (tree, modules, registered check IDs and count, endpoints, test count, frontend routes, how tokens are stored in the frontend). Do not change code.
- After EACH phase, stop and report in this format: files added / files modified (justify each) / commands run with real outputs / baseline comparison / OpenAPI diff / what is NOT done or unverified / proposal for next phase. Wait for my go-ahead.

## Phase 1 - Fix known limitations (verify first)
A review flagged these. Treat each as a HYPOTHESIS: write a failing test or reproduction first. If you cannot reproduce it, record "not reproducible" with evidence and change nothing.
1. JWT secret: in `VULNEX_ENV=production` require `VULNEX_SECRET` (>=32 chars) and refuse to start otherwise; dev keeps the local file.
2. Login throttling is in memory: persist attempts in SQLite (per username and per IP) so it survives restarts.
3. Kill switch is in memory: persist the flag in the DB; check it before every egress request and in the worker; audit changes.
4. Bootstrap-admin race: test with concurrent threads; fix only if two admins can be created.
5. Evidence redaction: broaden headers (api-key, token, secret, session, csrf, x-amz-*, etc.), query params, JSON body keys and high-entropy tokens in body excerpts. Add tests.
6. CORS check uses a hardcoded origin: test multiple origins (arbitrary external, `null`, target look-alike, target's own); make configurable.
7. Password policy: min 12 plus a bundled common-password denylist (NIST-style, no complexity regexes).
8. Token revocation: logout + per-user token version (bumped on password/role change). Skip refresh tokens unless trivial.
9. "No CSRF protection": verify whether any cookie-based auth exists. If auth is only the Authorization header, document that CSRF does not apply and add NO code.
10. Crawl scope: prove every crawl fetch goes through ScopedExecutor and is gated; add a test and bounds (depth, pages).
11. DNS answers: confirm every resolved IP is validated (add a test; change code only if a gap exists).
12. URL validation: server-side is the authority. Add tests for malformed/credentialed/non-http URLs; frontend validation is UX only.
13. SQLite is single-node: do NOT migrate. Add `docs/DEPLOYMENT.md` and `docs/KNOWN_LIMITATIONS.md`.
14. OpenAPI `runtime_authorization_verified` is always false: label it "declared, not verified" in the UI; do not fake verification.

## Phase 2 - Local vulnerable lab (built early so everything else has ground truth)
`lab/vulnerable_site/` - an intentionally vulnerable training app (like DVWA/Juice Shop), FAKE data only.
- It must refuse to start unless bound to loopback; docker-compose publishes 127.0.0.1 only; every page shows "INTENTIONALLY VULNERABLE - LOCAL LAB ONLY".
- Plant weaknesses matching the checks: missing/weak security headers, insecure cookies, reflective CORS with credentials, directory listing, verbose stack traces, fake `.git/HEAD` and `.env` fixtures (fake values), exposed API docs, source maps, an outdated-library file with a version banner, a weak-secret JWT endpoint, a BOLA-style API with two seeded users, an open redirect, an unescaped reflected parameter, and a SQL error leak on a toy SQLite DB.
- Also serve a `/hardened/` variant of each page, to measure false positives.
- `lab/ground_truth.json`: every planted weakness -> expected check ID -> path.
- `scripts/benchmark_lab.py`: run VULNEX against the lab (lab_mode authorization) and compute REAL precision/recall per check from ground truth. Output JSON; no embedded results.

## Phase 3 - CVSS
- `vulnex_core/cvss.py`: implement CVSS v3.1 base score (vector parse/validate, spec Roundup using integer arithmetic, severity band). Unit-test with FIRST examples: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8; same with S:C = 10.0; AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H = 7.8; zero-impact = 0.0. Cross-check against the PyPI `cvss` package in tests if installable.
- CVSS v4.0: do NOT hand-roll. Support it only via a verified library; otherwise report "v4 not supported".
- Every check declares a vector + written rationale in a mapping file; stored as `cvss_source = "vulnex_estimate"`. Findings from advisories (static/SCA, Nuclei CVEs) use the advisory's own vector/score with `cvss_source = "advisory"`.
- Additive columns on findings (vector, score, severity, source, rationale). KEEP the existing explainable priority score; show both in the UI with an explanation.
- Optional: CISA KEV/EPSS enrichment from a local cache, always with "last updated"; if no cache, show unavailable.

## Phase 4 - Expand to ~30 distinct detection checks
List the current registry first. Add only checks that are detection-only (GET/HEAD/OPTIONS, or DNS lookups restricted to authorized domains through the gated resolver). Candidates (pick feasible, skip anything intrusive): CSP quality, HSTS strength, HTTP->HTTPS redirect, cookie scope/prefixes, cache-control on sensitive pages, mixed content, missing SRI, third-party script inventory, JS library version fingerprint vs local advisory data, source map exposure, secrets in served JS (redacted), directory listing, stack-trace disclosure, robots/sitemap hints (list only, never auto-fetch disallowed paths), security.txt, backup-file probes (small bounded list), exposed admin paths (bounded, HEAD), open-redirect indicator (benign external URL, inspect Location only, never follow), reflected-input canary (benign unique token, no script payloads), clickjacking, version-disclosure headers, TLS cert expiry/hostname/protocol, SPF/DMARC/CAA, dangling-CNAME indicators, JWT observed in responses analysed offline (alg none, missing exp, tiny wordlist weak-secret check), GraphQL introspection via GET only, password forms over HTTP, CSRF-token absence on forms (low confidence).
Each check must have: unique ID, impact class, est_requests, CWE/OWASP, CVSS mapping, remediation text, tests (true positive on lab, NO finding on the hardened variant, coverage entry when blocked, respects excluded paths and budget). Generate `docs/CHECKS.md` from the registry by script so the count is derived, never typed.

## Phase 5 - Static tools
Static tools analyse LOCAL files only and get NO network.
- New adapter module modelled on the existing tool_adapters: detect binary + version (`shutil.which`), subprocess with argument lists (no shell), timeout, output cap, scrubbed env, and offline flags (e.g. Semgrep `--metrics=off` with a LOCAL rules directory, never `--config auto`).
- Tools: Semgrep (may not run natively on Windows; use Docker/WSL, else report unavailable), Bandit, a secrets scanner (gitleaks or detect-secrets; store file/line/rule/fingerprint only, NEVER the secret value), dependency scanning against locally cached OSV data. Anything needing internet (advisory updates) is an explicit, audited admin action, never part of a scan.
- Input path must resolve (realpath) inside `VULNEX_STATIC_ROOTS`; reject traversal and symlink escapes. Reuse the job/approval/audit flow.
- Normalize to findings with tool, rule ID, file:line, redacted snippet, CWE, CVSS (advisory or estimate), confidence.
- Tests use `tests/fixtures/static_vuln_app/` (labelled, expected hits). If a tool is not installed the test must show SKIPPED with the reason, never pass vacuously.
- Frontend: new "Static Analysis" tab.

## Phase 6 - Four new features
F1 Signed scan receipts: Ed25519 (local key, restrictive file permissions), Merkle root over evidence hashes + audit chain head + scope snapshot + tool versions. Endpoint plus an offline `scripts/verify_receipt.py`. Test: tampering with any evidence or audit row makes verification fail. Document that it proves integrity of VULNEX's records, not that testing was honest.
F2 Fix verification + scan diff: "Re-test" re-runs only the finding's originating check through the normal job flow. Statuses: fixed / still_open / regressed / inconclusive (errors or blocked requests are NEVER "fixed"). Diff two jobs by a stable fingerprint (check_id + normalised asset + title): new / resolved / persisting.
F3 Root-cause clustering: deterministic, explainable rules (e.g. same missing header across many URLs, same remediation key, same component), no ML. Rank fixes by total CVSS/priority removed; show members.
F4 Prompt-injection-hardened AI analyst: needs a configured model (local Ollama by default, or key via env); if none, return `unavailable` with no canned text. Input = structured findings with evidence IDs; target-controlled text is passed only as quoted data after sanitising and truncation. Output must validate against a pydantic schema; a deterministic post-check rejects any claim citing unknown evidence IDs or inventing/changing findings or severities. AI output is stored separately, labelled "AI-assisted", never alters the findings table and never influences scope/authorization. Redact secrets/PII before sending; audit a prompt hash. Tests with a fake LLM client (test-only): injection text in a banner does not change the result; unknown evidence ID rejected; malformed JSON rejected. Add an injection page to the lab. Docs must state that mitigations reduce, not eliminate, risk.

## Phase 7 - Browser extension (Chrome/Edge MV3) in `extension/`
"VULNEX Companion", passive only.
- Observes the active tab's response headers, cookie NAMES, CSP, forms and script inventory. Makes no requests to the page's origin itself and modifies nothing.
- Asks the backend (new endpoint) whether the current origin is covered by an ACTIVE, VERIFIED authorization; if not, show "not authorized - nothing is sent".
- `POST /api/v2/extension/observations`: server verifies origin against an active authorization and the caller's role; stores as `source=browser_extension`, confidence `client_reported`; it NEVER creates a finding on its own. "Verify server-side" creates a normal passive job through the approval flow.
- Security: only talks to the configured backend (default http://127.0.0.1:8000; non-loopback requires HTTPS + explicit setting); token in `chrome.storage.session`; minimal permissions; no remote code, no eval, strict CSP, no analytics; redact cookie values and auth headers before sending; CORS allows the exact `chrome-extension://<id>`, never a wildcard.
- Tests: unit tests for redaction/parsing, backend tests (unauthorized origin rejected, guest rejected). `extension/README.md` with load-unpacked steps. Do not claim browser E2E testing unless you ran it.

## Phase 8 - Extras (max 2, justify)
Options: authorization-aware BOLA tester (two user-supplied tokens, GET only, tokens never stored/logged), KEV/EPSS enrichment with offline cache, SARIF export, PDF/JSON/Markdown report from real records, UI pages for coverage map and Scope Red-Team.

## Frontend rules
New routes/tabs only; do not rewrite the dashboard. No hardcoded numbers in new components. Visibly label Simulated vs Real, AI-assisted, and estimate vs advisory. Handle loading/error/empty states. Run lint and build.

## Final deliverable
A table: requirement -> evidence (test name or command output) -> status (done / partial / not done), plus an honest "known gaps" list.