from vulnex_core.sarif import from_findings


def test_sarif_contains_only_supplied_findings():
    payload = from_findings([{"check_id": "headers", "title": "Missing CSP", "severity": "medium", "description": "x", "asset": "https://lab/", "evidence_id": "e1"}])
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"][0]["ruleId"] == "headers"
    assert payload["runs"][0]["results"][0]["properties"]["evidence_id"] == "e1"
