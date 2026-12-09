#!/usr/bin/env python3
import json
import sys
from pathlib import Path

# Make the script independent of the caller's current working directory.
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from fastapi.testclient import TestClient
from vulnex_core import init_core
from main import app
from vulnex_core.config import DEFAULT_DB
import os

def export_openapi(output_path: str):
    # Initialize core with a temp/default DB
    init_core(DEFAULT_DB)

    # Use TestClient for non-server API calls
    client = TestClient(app)

    try:
        response = client.get("/openapi.json")
        response.raise_for_status()
        spec = response.json()

        # Write the spec to the output path in UTF-8
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(spec, f, indent=2)

        print(f"Successfully exported OpenAPI spec to {output_path}")
        sys.exit(0)
    except Exception as e:
        print(f"Error exporting OpenAPI spec: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/export_openapi.py <output_path>", file=sys.stderr)
        sys.exit(2)
    export_openapi(sys.argv[1])
