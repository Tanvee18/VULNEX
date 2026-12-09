import pytest

from vulnex_core.cvss import evaluate, evaluate_v4, parse, score
from vulnex_core.findings import contextual_risk_details


@pytest.mark.parametrize(("vector", "expected"), [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_first_reference_vectors(vector, expected):
    assert score(vector) == expected


def test_cvss_rejects_incomplete_or_duplicate_metrics():
    with pytest.raises(ValueError):
        parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")
    with pytest.raises(ValueError):
        parse("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_cvss_result_labels_estimate():
    assert evaluate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["source"] == "vulnex_estimate"


@pytest.mark.parametrize(("vector", "expected"), [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 4.8),
])
def test_cvss_v4_reference_vectors(vector, expected):
    result = evaluate_v4(vector)
    assert result["version"] == "4.0"
    assert result["score"] == expected
    assert result["source"] == "FIRST_cvss_v4_reference_algorithm"


def test_cvss_v4_rejects_missing_base_metric():
    with pytest.raises(ValueError):
        evaluate_v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N")


def test_contextual_risk_is_explainable_and_not_cvss():
    row = {"severity": "high", "confidence": "medium"}
    result = contextual_risk_details(row, lab_mode=False)
    assert 0 <= result["score"] <= 100
    assert result["scale"].endswith("not CVSS v3.1 or v4.0")
    assert set(result["components"]) == {"severity", "confidence", "exposure", "asset_importance", "threat_context"}
    assert contextual_risk_details(row, lab_mode=True)["score"] < result["score"]
