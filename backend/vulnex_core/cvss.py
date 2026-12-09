"""CVSS v3.1 and standards-based CVSS v4.0 scoring helpers."""
import math
import re
import json
import subprocess
from pathlib import Path

_VALUES = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 6.42, "C": 7.52},
    "C": {"N": 0.0, "L": 0.22, "H": 0.56},
    "I": {"N": 0.0, "L": 0.22, "H": 0.56},
    "A": {"N": 0.0, "L": 0.22, "H": 0.56},
}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse(vector: str) -> dict[str, str]:
    raw = vector.strip()
    if not raw.startswith("CVSS:3.1/"):
        raise ValueError("invalid CVSS v3.1 vector prefix or syntax")
    values = {}
    for item in raw.removeprefix("CVSS:3.1/").split("/"):
        if ":" not in item:
            raise ValueError("invalid CVSS metric syntax")
        key, value = item.split(":", 1)
        if key in values or key not in _REQUIRED:
            raise ValueError(f"invalid or duplicate metric: {key}")
        values[key] = value
    if set(values) != set(_REQUIRED):
        raise ValueError("CVSS vector must contain all Base metrics")
    for key, value in values.items():
        bucket = "PR_C" if key == "PR" and values["S"] == "C" else ("PR_U" if key == "PR" else key)
        if value not in _VALUES[bucket]:
            raise ValueError(f"invalid value for {key}: {value}")
    return values


def _roundup(value: float) -> float:
    return math.ceil(value * 10 - 1e-10) / 10


def score(vector: str) -> float:
    m = parse(vector)
    iss = 1 - ((1 - _VALUES["C"][m["C"]]) * (1 - _VALUES["I"][m["I"]]) * (1 - _VALUES["A"][m["A"]]))
    if iss <= 0:
        return 0.0
    exploitability = 8.22 * _VALUES["AV"][m["AV"]] * _VALUES["AC"][m["AC"]] * _VALUES["PR_C" if m["S"] == "C" else "PR_U"][m["PR"]] * _VALUES["UI"][m["UI"]]
    if m["S"] == "U":
        impact = _VALUES["S"]["U"] * iss
        raw = min(impact + exploitability, 10.0)
    else:
        impact = _VALUES["S"]["C"] * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        raw = min(1.08 * (impact + exploitability), 10.0)
    return _roundup(raw)


def severity(value: float) -> str:
    if value == 0:
        return "None"
    if value < 4:
        return "Low"
    if value < 7:
        return "Medium"
    if value < 9:
        return "High"
    return "Critical"


def evaluate(vector: str) -> dict[str, object]:
    value = score(vector)
    return {"vector": vector, "score": value, "severity": severity(value), "source": "vulnex_estimate"}


def evaluate_v4(vector: str) -> dict[str, object]:
    """Evaluate a CVSS:4.0 vector with FIRST's published MacroVector algorithm.

    The reference lookup/scoring source is vendored under ``vulnex_core`` and
    executed through Node.js, which is already a required runtime for VULNEX's
    Next.js frontend.  No network access or target interaction is performed.
    """
    runner = Path(__file__).with_name("cvss_v4_runner.js")
    if not runner.exists():
        raise ValueError("CVSS v4 evaluator is not installed")
    try:
        proc = subprocess.run(
            ["node", str(runner)],
            input=json.dumps({"vector": vector}),
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("CVSS v4 evaluator could not be executed") from exc
    if proc.returncode != 0:
        raise ValueError(proc.stderr.strip() or "invalid CVSS v4 vector")
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError("CVSS v4 evaluator returned invalid output") from exc
    result["source"] = "FIRST_cvss_v4_reference_algorithm"
    return result
