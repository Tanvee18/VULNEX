"""Explainable, offline finding analysis.

This deliberately does not claim to be an LLM. It produces deterministic,
redaction-safe guidance from persisted finding metadata and can be replaced by
an approved provider later without changing report consumers.
"""


def analyze(finding: dict) -> dict:
    severity = str(finding.get("severity") or "info").lower()
    confidence = str(finding.get("confidence") or "unknown").lower()
    title = str(finding.get("title") or "Security finding")
    remediation = str(finding.get("remediation") or "Review the finding and apply the recommended control.")
    score = (finding.get("contextual_risk") or finding.get("priority") or {}).get("score")
    impact = {
        "critical": "This may enable severe compromise or material data loss and should be treated as an emergency.",
        "high": "This could materially affect confidentiality, integrity, or availability and should be fixed quickly.",
        "medium": "This weakens the security boundary and should be addressed during the next remediation cycle.",
        "low": "This is a lower-impact weakness that should be tracked and corrected as part of hardening.",
        "info": "This is informational evidence that can help validate the security baseline.",
    }.get(severity, "Review the observed behavior and its effect on the authorized asset.")
    return {
        "source": "local_rules",
        "summary": f"{title} was observed on the authorized asset.",
        "why_it_matters": impact,
        "confidence_explanation": f"The scanner recorded {confidence} confidence based on its evidence; validate before making a final risk decision.",
        "remediation_steps": [remediation, "Re-test the affected endpoint after remediation and retain the verification evidence."],
        "priority_rationale": f"Prioritize according to severity ({severity}), confidence ({confidence}), and contextual score ({score if score is not None else 'not assigned'}).",
    }
