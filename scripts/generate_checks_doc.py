import sys
sys.path.insert(0, "backend")
from vulnex_core.checks import CHECKS

with open("docs/CHECKS.md", "w", encoding="utf-8") as output:
    output.write("# Registered VULNEX checks\n\n")
    output.write(f"Runtime registry count: {len(CHECKS)}\n\n")
    output.write("| ID | Title | Impact | Estimated requests |\n|---|---|---|---:|\n")
    for check in CHECKS.values():
        output.write(f"| `{check.id}` | {check.title} | {check.impact} | {check.est_requests} |\n")
