#!/usr/bin/env python3
"""Compare two OpenAPI specs and show only additions (paths and schema fields)."""
import json
import sys


def load_spec(path):
    with open(path) as f:
        return json.load(f)


def get_paths(spec):
    return set(spec.get("paths", {}).keys())


def get_schema_props(spec, schema_name):
    return set(spec.get("components", {}).get("schemas", {}).get(schema_name, {}).get("properties", {}).keys())


def compare_specs(before_path, after_path):
    before = load_spec(before_path)
    after = load_spec(after_path)

    # Paths
    before_paths = get_paths(before)
    after_paths = get_paths(after)

    added_paths = after_paths - before_paths
    removed_paths = before_paths - after_paths

    print("=== PATHS ===")
    if added_paths:
        print("ADDED:")
        for p in sorted(added_paths):
            print(f"  + {p}")
    else:
        print("ADDED: (none)")

    if removed_paths:
        print("REMOVED (VIOLATION - should be additive only):")
        for p in sorted(removed_paths):
            print(f"  - {p}")
    else:
        print("REMOVED: (none)")

    # Schema properties - check common schemas
    all_schemas = set(before.get("components", {}).get("schemas", {}).keys()) | \
                  set(after.get("components", {}).get("schemas", {}).keys())

    print("\n=== SCHEMA PROPERTIES (additions only) ===")
    any_additions = False
    for schema in sorted(all_schemas):
        before_props = get_schema_props(before, schema)
        after_props = get_schema_props(after, schema)
        added = after_props - before_props
        removed = before_props - after_props
        if added:
            print(f"  {schema}: + {', '.join(sorted(added))}")
            any_additions = True
        if removed:
            print(f"  {schema}: - {', '.join(sorted(removed))} (VIOLATION)")

    if not any_additions:
        print("  (no schema property additions)")

    # Summary
    violations = len(removed_paths) > 0
    for schema in all_schemas:
        before_props = get_schema_props(before, schema)
        after_props = get_schema_props(after, schema)
        if before_props - after_props:
            violations = True

    if violations:
        print("\nVIOLATIONS FOUND: Removed paths or schema properties")
        return 1
    else:
        print("\nADDITIVE ONLY: No removals detected")
        return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: openapi_diff.py <before.json> <after.json>")
        sys.exit(2)
    sys.exit(compare_specs(sys.argv[1], sys.argv[2]))