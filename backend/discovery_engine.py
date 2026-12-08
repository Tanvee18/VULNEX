
from datetime import datetime, timezone

from scope_manager import require_in_scope


def discover_assets(target: str) -> dict:
    # Enforce the local scope registry before discovery.
    approved_target = require_in_scope(target)

    # Simulation only: no network requests or scans.
    assets = [
        {
            "hostname": approved_target,
            "type": "Primary Domain",
            "status": "Simulated",
        },
        {
            "hostname": f"api.{approved_target}",
            "type": "API Subdomain",
            "status": "Simulated",
        },
        {
            "hostname": f"www.{approved_target}",
            "type": "Web Subdomain",
            "status": "Simulated",
        },
    ]

    return {
        "success": True,
        "target": approved_target,
        "mode": "simulation",
        "assets": assets,
        "total_assets": len(assets),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "message": "Simulated discovery completed. No network scanning performed.",
    }
