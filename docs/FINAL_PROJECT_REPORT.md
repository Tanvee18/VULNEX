# VULNEX implementation audit

This report reflects the current repository state and commands actually run. It does not treat generated documentation as proof of execution.

| Phase | Status | Evidence |
|---|---|---|
| 1. Security remediation | DONE for the implemented scope | Backend suite: 79 passed. Persistent throttle, fail-closed kill switch, token-version checks, migration, redaction, URL/DNS scope tests are exercised. |
| 2. Local vulnerable lab | PARTIAL | `lab/vulnerable_site/app.py` is loopback-only and smoke-tested; `ground_truth.json` and benchmark script exist. Full VULNEX precision/recall run still requires creating an authorized job against the lab. |
| 3. CVSS v3.1 + v4 | DONE for supported scoring paths | `tests/test_cvss.py` and CVSS v4 reference-runner tests pass. CVSS v4 vectors can be assigned per finding and are included in JSON/Markdown reports; contextual priority remains a separate score. |
| 4. Detection checks | PARTIAL | Registry contains 9 real checks, including a lab-only safe-validation profile with reflected-XSS, inert SQLi error-signal, disclosure, JWT, and SSRF-simulation probes; the requested ~30-check expansion is not complete. Certificate Transparency discovery is implemented as a passive discovery source, not a vulnerability check. |
| 5. Static tools | PARTIAL | Offline inventory and Bandit adapter exist; Semgrep/secrets/dependency normalization and UI are not complete. |
| 6. Platform features | PARTIAL | Existing traffic/drift/repeater workbench remains; SARIF and Markdown export, contextual risk scoring, and capability reporting are added. Signed receipts, fix verification, clustering, and AI analyst are not complete. |
| 7. Browser companion | PARTIAL | MV3 passive extension, authorization-gated observation endpoint, server-side header redaction, authenticated dashboard observation health/listing, and bounded persisted retry queue exist; browser E2E was not run. |
| 8. Extras | PARTIAL | SARIF and Markdown exports are implemented from persisted findings; PDF is available through dashboard print-to-PDF. Full receipt verification is not implemented. |

## Verification

- Backend: `python -m pytest -q` → 79 passed.
- Frontend: `npm run build` → production build passed.
- Frontend lint: exits successfully with warnings only; warnings are existing React hook/style warnings, not suppressed errors.
- OpenAPI: `scripts/openapi_diff.py` reports additive-only changes: extension authorization/observation, SARIF report, logout, and added request fields.
- Lab smoke test: loopback server returned the lab banner and fake `.env` fixture; no public target was contacted.

## Known gaps

ZAP remains unavailable until its Docker image is present and explicitly enabled. Nuclei has a Docker adapter and a reviewed-template boundary, but remains opt-in. CT monitoring supports bounded per-assessment discovery and optional worker polling via `VULNEX_CT_POLL_S`; it is passive inventory and never auto-scans candidates. Confirmed SQLi and cross-user BOLA validation, AI analysis, signed receipts, fix verification, root-cause clustering, and the full 30-check registry are not claimed as complete. The lab-only validation profile covers reflected XSS, one inert SQLi error-signal candidate, unauthenticated API disclosure, JWT configuration, and the lab's SSRF simulation using harmless GET probes; it is not a general exploit engine. The static adapter only runs local analysis and returns unavailable when a binary is missing. The extension has not had Chrome or Edge end-to-end testing. Completed/failed/cancelled jobs are intentionally separated into the authenticated `/history` page; the dashboard shows only active work and the newest completed result.
