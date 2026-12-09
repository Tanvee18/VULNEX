"""Guarded, non-destructive validation probes for the bundled training lab."""
import base64
import json
import secrets
from urllib.parse import quote

from .findings import FindingDraft


def run_lab_validation(ctx) -> list[FindingDraft]:
    if not getattr(ctx.executor.gate.auth, "lab_mode", False):
        ctx.coverage.append({"check_id": "safe-validation", "probe": "*", "status": "not_applicable",
                             "reason": "Safe active validation is limited to an explicitly attested lab authorization."})
        return []
    drafts: list[FindingDraft] = []
    marker = "VULNEX" + secrets.token_hex(6)
    probes = [(f"/search?q={quote('<vulnex>'+marker+'</vulnex>')}", "reflected-xss"),
              (f"/search?q={quote(chr(39))}", "sqli-error-signal"),
              ("/api/users", "information-disclosure"),
              ("/api/preview?url=http%3A%2F%2F127.0.0.1%2F", "ssrf-simulation"),
              ("/jwt", "jwt-analysis")]
    for path, kind in probes:
        try:
            result = ctx.executor.fetch(ctx.origin + path, follow_redirects=False)
        except Exception as exc:
            ctx.coverage.append({"check_id": "safe-validation", "probe": path, "status": "failed", "reason": type(exc).__name__})
            continue
        ctx.coverage.append({"check_id": "safe-validation", "probe": path, "status": "tested", "reason": f"GET returned HTTP {result.status}"})
        text = result.text(20000)
        if kind == "reflected-xss" and marker in text:
            drafts.append(FindingDraft("safe-validation", "Reflected input is returned unsafely", "high",
                f"A harmless marker was reflected by {result.final_url} without safe output encoding.",
                "Contextually encode untrusted output and apply a strict output-encoding policy.", result,
                "CWE-79", "A03:2021 Injection", "high", rule_key="reflected-xss"))
        elif kind == "sqli-error-signal":
            # A single inert quote is used only in the explicitly attested
            # training lab. This is a candidate signal, not exploit proof:
            # no data-changing query, authentication bypass, or time delay is
            # attempted, and the evidence is retained for operator review.
            lowered = text.lower()
            signatures = ("sql syntax", "sqlite error", "mysql", "postgresql", "ora-", "odbc sql")
            if result.status >= 500 and any(signature in lowered for signature in signatures):
                drafts.append(FindingDraft("safe-validation", "Potential SQL injection error signal", "high",
                    f"A harmless quote probe returned a database error signature from {result.final_url}; this is a lab-only candidate and requires manual confirmation.",
                    "Use parameterized queries, validate input, and review the captured stack/error response. Do not rely on string concatenation.", result,
                    "CWE-89", "A03:2021 Injection", "medium", excerpt_override=text[:1000], rule_key="sqli-error-signal"))
        elif kind == "information-disclosure" and result.status == 200 and '"email"' in text:
            drafts.append(FindingDraft("safe-validation", "Unauthenticated API information disclosure", "medium",
                f"{result.final_url} returned user records without an authenticated session.",
                "Require authentication and return only fields needed by the caller.", result,
                "CWE-200", "A01:2021 Broken Access Control", "high", rule_key="api-information-disclosure"))
        elif kind == "ssrf-simulation" and "simulated_response" in text:
            drafts.append(FindingDraft("safe-validation", "SSRF-like behavior exposed by training lab", "low",
                f"The lab endpoint accepted an internal URL and returned a simulated internal response at {result.final_url}.",
                "Validate outbound destinations against an allowlist and block private/link-local address ranges.", result,
                "CWE-918", "A10:2021 Server-Side Request Forgery", "high", rule_key="ssrf-simulation"))
        elif kind == "jwt-analysis":
            try:
                token = json.loads(text).get("token", "")
                parts = token.split(".")
                decode = lambda value: json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
                header, payload = decode(parts[0]), decode(parts[1])
            except (ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
                continue
            if header.get("alg") in ("none", None) or "exp" not in payload:
                drafts.append(FindingDraft("safe-validation", "JWT has unsafe algorithm or lifetime configuration", "high",
                    f"The lab endpoint exposed a JWT whose header/payload uses algorithm '{header.get('alg')}' and lacks a required expiry.",
                    "Pin an approved signing algorithm, verify the signature, and require short-lived exp/iss/aud claims.", result,
                    "CWE-347", "A02:2021 Cryptographic Failures", "high", excerpt_override="JWT header/payload redacted",
                    rule_key="jwt-configuration"))
    return drafts
