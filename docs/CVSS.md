# VULNEX CVSS

VULNEX includes a dependency-free CVSS v3.1 Base Score evaluator and a CVSS v4.0 evaluator in `backend/vulnex_core/cvss.py`. CVSS v4 uses FIRST's published MacroVector lookup and scoring algorithm (BSD-2-Clause source attribution is preserved in the vendored files). Use `POST /api/v2/cvss/v4/score` with an explicit `CVSS:4.0/...` vector. CVSS scores are not inferred from finding severity: a finding must have an explicitly reviewed vector before a CVSS score is reported. The separate VULNEX contextual priority score is not CVSS.

Reference: [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4.0/cvss-v40-specification.pdf).
