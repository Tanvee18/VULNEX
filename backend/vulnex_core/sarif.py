"""SARIF 2.1.0 export from persisted VULNEX findings."""
def from_findings(findings: list[dict]) -> dict:
    rules = {}
    results = []
    for item in findings:
        rule_id = item.get("check_id", "vulnex-finding")
        rules.setdefault(rule_id, {"id": rule_id, "name": item.get("title", rule_id)})
        result = {"ruleId": rule_id, "level": {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}.get(item.get("severity"), "warning"), "message": {"text": item.get("description", "")}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": item.get("asset", "")}}}]}
        if item.get("evidence_id"):
            result["properties"] = {"evidence_id": item["evidence_id"], "confidence": item.get("confidence")}
        results.append(result)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "VULNEX", "rules": list(rules.values())}}, "results": results}]}
