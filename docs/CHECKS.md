# Registered VULNEX checks

Runtime registry count: 9

| ID | Title | Impact | Estimated requests |
|---|---|---|---:|
| `security-headers` | HTTP security header review | passive | 1 |
| `exposed-files` | Sensitive file and backup exposure | safe-active | 11 |
| `network-surface` | Authorized TCP port and service discovery | safe-active | 0 |
| `api-spec-discovery` | OpenAPI / Swagger schema discovery | safe-active | 4 |
| `tls-configuration` | TLS certificate and protocol review | safe-active | 1 |
| `web-crawl` | Same-origin endpoint crawl | safe-active | 20 |
| `http-method-posture` | HTTP method posture (OPTIONS only) | safe-active | 1 |
| `cors-policy` | CORS origin policy review | safe-active | 5 |
| `safe-validation` | Guarded lab validation probes (XSS, SQLi error signal, disclosure, SSRF simulation, JWT) | safe-active | 5 |
